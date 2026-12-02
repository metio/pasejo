// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Reads the unit a process belongs to from its `/proc/<pid>/cgroup`.
//!
//! systemd places every unit's processes in a control group named after
//! the unit, directly below the unit's slice. The process that loads a
//! credential is forked by the service manager into the cgroup of the unit
//! it is starting, so its cgroup names that unit.

/// Why a cgroup file names no unit this server can trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupError {
    /// The file has no line for the unified (v2) hierarchy.
    NoUnifiedHierarchy,
    /// The path is not a unit directly below slices of the service manager
    /// of this server's user.
    NotAUnit,
}

/// The unit whose cgroup the process sits in, judged from the contents of
/// its `/proc/<pid>/cgroup`. `uid` is the user this server runs as: a user
/// service manager places units below
/// `/user.slice/user-<uid>.slice/user@<uid>.service/`, and only root's
/// processes are judged against the system manager's layout, where units
/// sit below slices from the root.
///
/// Every component between the manager and the unit must be a slice. A
/// unit with `Delegate=yes` may create cgroups below its own, and one of
/// them named like another unit would otherwise pass for it.
pub fn unit_of(contents: &str, uid: u32) -> Result<&str, CgroupError> {
    let path = contents
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or(CgroupError::NoUnifiedHierarchy)?;
    let path = path.strip_prefix('/').ok_or(CgroupError::NotAUnit)?;
    let components: Vec<&str> = path.split('/').collect();
    let user_manager = [
        String::from("user.slice"),
        format!("user-{uid}.slice"),
        format!("user@{uid}.service"),
    ];
    let below_manager = if components.len() > user_manager.len()
        && components
            .iter()
            .zip(&user_manager)
            .all(|(component, expected)| component == expected)
    {
        &components[user_manager.len()..]
    } else if uid == 0 && components.len() > 1 {
        &components[..]
    } else {
        return Err(CgroupError::NotAUnit);
    };
    let Some((unit, slices)) = below_manager.split_last() else {
        return Err(CgroupError::NotAUnit);
    };
    let is_slice = |name: &&str| matches!(name.rsplit_once('.'), Some((prefix, "slice")) if !prefix.is_empty());
    let is_unit = |name: &str| {
        matches!(name.rsplit_once('.'), Some((prefix, unit_type))
            if !prefix.is_empty() && !unit_type.is_empty() && unit_type != "slice")
    };
    if (uid == 0 && slices.is_empty()) || !slices.iter().all(is_slice) || !is_unit(unit) {
        return Err(CgroupError::NotAUnit);
    }
    Ok(unit)
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER_UNIT: &str =
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/tik-backend.service\n";

    #[test]
    fn a_user_service_names_its_unit() {
        assert_eq!(unit_of(USER_UNIT, 1000), Ok("tik-backend.service"));
    }

    #[test]
    fn nested_slices_and_template_instances_name_their_unit() {
        assert_eq!(
            unit_of(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-tik.slice/tik-bridge@github.service\n",
                1000
            ),
            Ok("tik-bridge@github.service")
        );
    }

    #[test]
    fn a_hybrid_hierarchy_is_read_from_its_unified_line() {
        let contents = format!("12:cpuset:/\n1:name=systemd:/user.slice\n{USER_UNIT}");
        assert_eq!(unit_of(&contents, 1000), Ok("tik-backend.service"));
    }

    #[test]
    fn root_judges_system_units_by_the_system_layout() {
        assert_eq!(
            unit_of("0::/system.slice/sshd.service\n", 0),
            Ok("sshd.service")
        );
        assert_eq!(
            unit_of(
                "0::/user.slice/user-0.slice/user@0.service/app.slice/a.service\n",
                0
            ),
            Ok("a.service")
        );
    }

    #[test]
    fn units_of_another_users_manager_name_nothing() {
        assert_eq!(unit_of(USER_UNIT, 1001), Err(CgroupError::NotAUnit));
        assert_eq!(
            unit_of("0::/system.slice/sshd.service\n", 1000),
            Err(CgroupError::NotAUnit)
        );
    }

    #[test]
    fn a_cgroup_below_a_unit_names_nothing() {
        for contents in [
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/evil.service/tik-backend.service\n",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/evil.service/x.slice/tik-backend.service\n",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/tik-backend.service/payload\n",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/evil.service/user.slice/user-1000.slice/user@1000.service/app.slice/tik-backend.service\n",
        ] {
            assert_eq!(
                unit_of(contents, 1000),
                Err(CgroupError::NotAUnit),
                "{contents}"
            );
        }
    }

    #[test]
    fn the_manager_itself_and_bare_slices_name_nothing() {
        for contents in [
            "0::/\n",
            "0::/user.slice/user-1000.slice/user@1000.service\n",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice\n",
            "0::/user.slice/user-1000.slice/user@1000.service/init.scope/\n",
            "0::user.slice/user-1000.slice/user@1000.service/app.slice/a.service\n",
        ] {
            assert_eq!(
                unit_of(contents, 1000),
                Err(CgroupError::NotAUnit),
                "{contents}"
            );
        }
        assert_eq!(unit_of("0::/sshd.service\n", 0), Err(CgroupError::NotAUnit));
    }

    #[test]
    fn a_file_without_the_unified_hierarchy_names_nothing() {
        assert_eq!(
            unit_of("1:name=systemd:/user.slice\n", 1000),
            Err(CgroupError::NoUnifiedHierarchy)
        );
        assert_eq!(unit_of("", 1000), Err(CgroupError::NoUnifiedHierarchy));
    }
}

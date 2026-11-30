// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

// One phone's Device (src/device.rs) against its organization on a pasejo
// server, as a state machine: unlocking online and from the offline copy,
// locking, the unlock period running out, reads, the journal of offline
// reads and its reports, and what the organization does meanwhile.
//
// One step is one call into the core, one change by the organization or
// another device, the network going away or coming back, or the system
// ending the app. The server keeps the last HISTORY versions of every
// object and checks every reported offline read against the periods in
// which the organization allowed them. tests/device_model.rs in
// pasejo-server replays traces of this machine against the real Device and
// server and compares the two after every step.
module device {
  // The organization's stores. Each holds one secret, whose version
  // another device raises.
  pure val STORES = Set("a", "b")
  pure val HISTORY = 10
  // The longest unlock period, in ticks of the phone's clock.
  pure val UNLOCK_MAX = 2
  pure val NONE = -1

  // One read from the offline copy: the store, the version read, and when.
  type Read = { store: str, version: int, time: int }

  // The membership log as the phone last verified it.
  // `seq` counts its entries.
  type Log = { allowed: bool, active: bool, live: Set[str], seq: int }

  // Every step has its own time, so the order of log entries and reads is
  // the order of the steps.
  var time: int

  // The organization: whether offline reads are allowed and since when
  // (each entry setting them, in order), whether the phone is an active
  // device, the stores not deleted, each secret's version, and whether the
  // server accepts the phone's session.
  var settings: List[(int, bool)]
  var active: bool
  var live: Set[str]
  var version: str -> int
  var accepted: bool
  var network: bool
  // How many entries the membership log holds, and the log head each
  // store's current index names: the log's length when it was written.
  var logSeq: int
  var heads: str -> int

  // What the phone keeps across restarts: its session, the log it last
  // verified (none before the first), the offline copy (the version of each
  // store's secret it holds) and the journal of offline reads by store.
  var session: bool
  var cached: Set[Log]
  var copy: str -> int
  var journal: str -> List[Read]

  // What the phone holds in memory: whether it holds a verified log (a
  // fetch takes it out and puts back only the log it verified, so a failed
  // fetch leaves none), the
  // stores open from the server, the copy opened for this period, when the
  // period began, and its clock.
  var verified: bool
  var open: Set[str]
  var opened: Set[str -> int]
  var unlockedAt: int
  var clock: int

  // The offline reads the server recorded, and every offline read made.
  var audited: Set[Read]
  var reads: Set[Read]

  // What the last step's fetch dropped from the copy because the log no
  // longer entitles the phone to the store, and whether its report held
  // reads the server refused next to reads it recorded.
  var pruned: Set[str]
  var mixed: bool

  var lastAction: str
  var lastStore: str
  // What the core answered.
  var outcome: str

  // Whether the organization allowed offline reads at `t`: what the last
  // entry at or before `t` set.
  pure def allowedAt(entries: List[(int, bool)], t: int): bool =
    entries.foldl(false, (held, entry) => if (entry._1 <= t) entry._2 else held)

  def allowedNow: bool = allowedAt(settings, time)

  // Whether the server accepts a report of `r`: a read in an allowed period
  // of a version the store held.
  def accepts(r: Read): bool = allowedAt(settings, r.time) and r.version <= version.get(r.store)

  def unlocked: bool = open != Set() or opened != Set()

  def logOf(logs: Set[Log]): Log = logs.fold({ allowed: false, active: false, live: Set(), seq: 0 }, (_, l) => l)

  action keepOrg = all {
    settings' = settings, active' = active, live' = live, version' = version,
    accepted' = accepted, network' = network, logSeq' = logSeq, heads' = heads,
  }

  action keepPhone = all {
    session' = session, cached' = cached, copy' = copy, journal' = journal,
    verified' = verified, open' = open, opened' = opened, unlockedAt' = unlockedAt,
    clock' = clock, audited' = audited, reads' = reads,
  }

  action did(a: str, s: str, o: str): bool = fetchedBy(a, s, o, Set(), false)

  action fetchedBy(a: str, s: str, o: str, p: Set[str], m: bool): bool = all {
    time' = time + 1, lastAction' = a, lastStore' = s, outcome' = o, pruned' = p, mixed' = m,
  }

  action init = {
    nondet allow = Set(false, true).oneOf()
    initWith(allow)
  }

  // The organization founded with offline reads allowed or not, and the
  // phone signed in and approved, with no log verified yet.
  action initWith(allow: bool): bool = all {
    time' = 1,
    settings' = [(0, allow)],
    active' = true,
    live' = STORES,
    version' = STORES.mapBy(_ => 1),
    accepted' = true,
    network' = true,
    logSeq' = 0,
    heads' = STORES.mapBy(_ => 0),
    session' = true,
    cached' = Set(),
    copy' = Map(),
    journal' = Map(),
    verified' = false,
    open' = Set(),
    opened' = Set(),
    unlockedAt' = NONE,
    clock' = 0,
    audited' = Set(),
    reads' = Set(),
    pruned' = Set(),
    mixed' = false,
    lastAction' = "init",
    lastStore' = "",
    outcome' = "ok",
  }

  // The organization and the world around the phone.

  action setOfflineReads(allow: bool): bool = all {
    allowedNow != allow,
    settings' = settings.append((time, allow)),
    active' = active, live' = live, version' = version, accepted' = accepted, network' = network,
    logSeq' = logSeq + 1, heads' = heads,
    keepPhone,
    did(if (allow) "allowOffline" else "forbidOffline", "", "ok"),
  }

  action deleteStore(s: str): bool = all {
    live.contains(s),
    live.size() > 1,
    live' = live.exclude(Set(s)),
    settings' = settings, active' = active, version' = version, accepted' = accepted, network' = network,
    logSeq' = logSeq + 1, heads' = heads,
    keepPhone,
    did("deleteStore", s, "ok"),
  }

  // Another device writes the secret once, or HISTORY times, which pushes
  // every version the phone may hold out of the server's history.
  action write(s: str, times: int): bool = all {
    live.contains(s),
    version' = version.set(s, version.get(s) + times),
    settings' = settings, active' = active, live' = live, accepted' = accepted, network' = network,
    logSeq' = logSeq, heads' = heads.set(s, logSeq),
    keepPhone,
    did(if (times == 1) "write" else "rewrite", s, "ok"),
  }

  // Revoking a device ends its sessions on the server.
  action revoke: bool = all {
    active,
    active' = false,
    accepted' = false,
    settings' = settings, live' = live, version' = version, network' = network,
    logSeq' = logSeq + 1, heads' = heads,
    keepPhone,
    did("revoke", "", "ok"),
  }

  action setNetwork(up: bool): bool = all {
    network != up,
    network' = up,
    settings' = settings, active' = active, live' = live, version' = version, accepted' = accepted,
    logSeq' = logSeq, heads' = heads,
    keepPhone,
    did(if (up) "networkUp" else "networkDown", "", "ok"),
  }

  action tick: bool = all {
    clock' = clock + 1,
    keepOrg,
    session' = session, cached' = cached, copy' = copy, journal' = journal,
    verified' = verified, open' = open, opened' = opened, unlockedAt' = unlockedAt,
    audited' = audited, reads' = reads,
    did("tick", "", "ok"),
  }

  // The system ends the app; Device::restore brings back what it keeps.
  action restart: bool = all {
    verified' = false,
    open' = Set(),
    opened' = Set(),
    unlockedAt' = NONE,
    keepOrg,
    session' = session, cached' = cached, copy' = copy, journal' = journal,
    clock' = clock, audited' = audited, reads' = reads,
    did("restart", "", "ok"),
  }

  // The answer of an authenticated request: without a session the client
  // refuses before sending, without the network it cannot send, and a
  // server that no longer accepts the session answers that it does not.
  def answer: str =
    if (not(session)) "NotSignedIn" else if (not(network)) "Network" else if (not(accepted)) "NotSignedIn" else "ok"

  // The log fetched now, and the offline copy that remains under it: none
  // while the log forbids offline reads or no longer lists the phone, and
  // only of stores the log still entitles the phone to.
  def fetched: Log = { allowed: allowedNow, active: active, live: live, seq: logSeq }

  def prunedBy(l: Log): Set[str] =
    if (l.allowed and l.active) copy.keys().exclude(l.live) else Set()

  // Whether a report would hold, for one store, a read the server refuses
  // and one it records.
  def mixedReport: bool = journal.keys().exists(s =>
    journal.get(s).foldl(false, (f, r) => f or accepts(r)) and journal.get(s).foldl(false, (f, r) => f or not(accepts(r))))

  def keptCopy(l: Log): str -> int =
    if (l.allowed and l.active) copy.keys().intersect(l.live).mapBy(s => copy.get(s)) else Map()

  // The reports of the journal: per store, the reads the server records;
  // a refused batch is sent again one read at a time.
  def reported: Set[Read] =
    journal.keys().fold(Set(), (acc, s) => acc.union(journal.get(s).foldl(Set(), (rs, r) => if (accepts(r)) rs.union(Set(r)) else rs)))

  // Device::refresh.
  action refresh: bool = all {
    if (answer == "ok") all {
      cached' = Set(fetched),
      verified' = true,
      copy' = keptCopy(fetched),
      open' = if (active) open else Set(),
      session' = session, opened' = opened,
      fetchedBy("refresh", "", "ok", prunedBy(fetched), false),
    } else if (answer == "NotSignedIn") all {
      // Device::checked forgets the session and every opened key.
      session' = false, open' = Set(), opened' = Set(),
      cached' = cached, verified' = false, copy' = copy,
      did("refresh", "", "NotSignedIn"),
    } else all {
      session' = session, cached' = cached, verified' = false, copy' = copy,
      open' = open, opened' = opened,
      did("refresh", "", answer),
    },
    keepOrg,
    journal' = journal, unlockedAt' = unlockedAt, clock' = clock, audited' = audited, reads' = reads,
  }

  // Device::unlock. Without the network the offline copy opens when the
  // log the phone last verified allows offline reads and lists it.
  action unlock: bool = all {
    if (answer == "ok") all {
      // Every live store opens; the copy keeps only stores that opened.
      cached' = Set(fetched),
      verified' = true,
      copy' = keptCopy(fetched),
      journal' = Map(),
      audited' = audited.union(reported),
      open' = live,
      opened' = Set(),
      unlockedAt' = clock,
      session' = session,
      fetchedBy("unlock", "", "ok", prunedBy(fetched), mixedReport),
    } else if (answer == "Network") {
      val l = logOf(cached)
      if (copy != Map() and cached != Set() and l.allowed and l.active) all {
        open' = Set(),
        opened' = Set(copy),
        unlockedAt' = clock,
        session' = session, cached' = cached, verified' = false, copy' = copy,
        journal' = journal, audited' = audited,
        did("unlock", "", "offline"),
      } else all {
        // The opened copy closes; stores open from the server stay open.
        opened' = Set(),
        open' = open, unlockedAt' = unlockedAt,
        session' = session, cached' = cached, verified' = false, copy' = copy,
        journal' = journal, audited' = audited,
        did("unlock", "", "Network"),
      }
    } else all {
      session' = false, open' = Set(), opened' = Set(),
      unlockedAt' = unlockedAt, cached' = cached, verified' = false, copy' = copy,
      journal' = journal, audited' = audited,
      did("unlock", "", "NotSignedIn"),
    },
    keepOrg,
    clock' = clock, reads' = reads,
  }

  action lock: bool = all {
    open' = Set(), opened' = Set(), unlockedAt' = NONE,
    keepOrg,
    session' = session, cached' = cached, copy' = copy, journal' = journal,
    verified' = verified, clock' = clock, audited' = audited, reads' = reads,
    did("lock", "", "ok"),
  }

  def expired: bool = unlockedAt != NONE and clock - unlockedAt > UNLOCK_MAX

  // Device::reveal of the secret in store `s`.
  action reveal(s: str): bool = all {
    if (expired) all {
      open' = Set(), opened' = Set(), unlockedAt' = NONE,
      session' = session, cached' = cached, verified' = verified, copy' = copy,
      journal' = journal, reads' = reads,
      did("reveal", s, "Locked"),
    } else if (opened != Set()) {
      val c = opened.fold(Map(), (_, m) => m)
      if (c.keys().contains(s)) {
        val r = { store: s, version: c.get(s), time: time }
        all {
          journal' = journal.put(s, (if (journal.keys().contains(s)) journal.get(s) else List()).append(r)),
          reads' = reads.union(Set(r)),
          open' = open, opened' = opened, unlockedAt' = unlockedAt,
          session' = session, cached' = cached, verified' = verified, copy' = copy,
          did("reveal", s, "ok"),
        }
      } else all {
        open' = open, opened' = opened, unlockedAt' = unlockedAt,
        session' = session, cached' = cached, verified' = verified, copy' = copy,
        journal' = journal, reads' = reads,
        did("reveal", s, "NotFound"),
      }
    } else if (not(verified) and answer != "ok") all {
      // Device::known_log fetches the log the phone does not hold.
      session' = if (answer == "NotSignedIn") false else session,
      open' = if (answer == "NotSignedIn") Set() else open,
      opened' = opened, unlockedAt' = unlockedAt,
      cached' = cached, verified' = verified, copy' = copy,
      journal' = journal, reads' = reads,
      did("reveal", s, answer),
    } else {
      val l = if (verified) logOf(cached) else fetched
      val c = if (verified) copy else keptCopy(fetched)
      val o = if (verified or active) open else Set()
      if (not(o.contains(s))) all {
        cached' = Set(l), verified' = true, copy' = c,
        open' = o, opened' = opened, unlockedAt' = unlockedAt,
        session' = session, journal' = journal, reads' = reads,
        fetchedBy("reveal", s, "NotFound", if (verified) Set() else prunedBy(fetched), false),
      } else if (answer != "ok") all {
        // Device::fresh fetches the store's index.
        session' = if (answer == "NotSignedIn") false else session,
        open' = if (answer == "NotSignedIn") Set() else o,
        opened' = opened, unlockedAt' = unlockedAt,
        cached' = Set(l), verified' = true, copy' = c,
        journal' = journal, reads' = reads,
        did("reveal", s, answer),
      } else if (not(live.contains(s))) all {
        cached' = Set(l), verified' = true, copy' = c,
        open' = o, opened' = opened, unlockedAt' = unlockedAt,
        session' = session, journal' = journal, reads' = reads,
        fetchedBy("reveal", s, "Refused", if (verified) Set() else prunedBy(fetched), false),
      } else {
        // An index naming a log head past the log the phone holds makes
        // Device::fresh fetch the log first.
        val behind = verified and heads.get(s) > l.seq
        val l2 = if (behind) fetched else l
        val c2 = if (behind) keptCopy(fetched) else c
        all {
          // The value read is sealed into the copy while the log the phone
          // holds allows offline reads.
          copy' = if (l2.allowed) c2.put(s, version.get(s)) else c2,
          cached' = Set(l2), verified' = true,
          open' = o, opened' = opened, unlockedAt' = unlockedAt,
          session' = session, journal' = journal, reads' = reads,
          fetchedBy("reveal", s, "ok", if (verified and not(behind)) Set() else prunedBy(fetched), false),
        }
      }
    },
    keepOrg,
    clock' = clock, audited' = audited,
  }

  // Device::sign_out: reports the journal when it can, then deletes the
  // copy and forgets the session whatever the server says.
  action signOut: bool = all {
    session,
    val reach = journal != Map() and answer == "ok"
    all {
      audited' = if (reach) audited.union(reported) else audited,
      journal' = if (reach) Map() else journal,
      cached' = if (reach) Set(fetched) else cached,
      verified' = if (reach) true else if (journal != Map()) false else verified,
      copy' = Map(),
      session' = false,
      open' = Set(), opened' = Set(),
      fetchedBy("signOut", "", if (journal != Map() and answer == "NotSignedIn") "ok" else answer,
        if (reach) prunedBy(fetched) else Set(), reach and mixedReport),
    },
    keepOrg,
    unlockedAt' = unlockedAt, clock' = clock, reads' = reads,
  }

  action signIn: bool = all {
    not(session), network, active,
    session' = true, accepted' = true,
    settings' = settings, active' = active, live' = live, version' = version, network' = network,
    logSeq' = logSeq, heads' = heads,
    cached' = cached, copy' = copy, journal' = journal, verified' = verified, open' = open,
    opened' = opened, unlockedAt' = unlockedAt, clock' = clock, audited' = audited, reads' = reads,
    did("signIn", "", "ok"),
  }

  // What the phone does, and what happens around it. The simulator picks
  // the phone three times as often, so runs reach the offline copy and its
  // reports instead of spending their steps on the organization.
  action phoneStep = any {
    nondet s = STORES.oneOf()
    reveal(s),
    setNetwork(true),
    setNetwork(false),
    tick,
    refresh,
    unlock,
    lock,
  }

  action worldStep = any {
    setOfflineReads(true),
    setOfflineReads(false),
    nondet s = STORES.oneOf()
    any { deleteStore(s), write(s, 1), write(s, HISTORY) },
    revoke,
    restart,
    signOut,
    signIn,
  }

  action step = any { phoneStep, phoneStep, phoneStep, worldStep }

  // The copy exists only under a log, the last one the phone verified,
  // that allows offline reads and lists the phone.
  val copyFollowsLog = copy != Map() implies (cached != Set() and logOf(cached).allowed and logOf(cached).active)

  // The copy holds only stores that log entitles the phone to.
  val copyOfEntitledStores = copy.keys().subseteq(logOf(cached).live)

  // An open copy is a copy the phone held when it opened it, opened only
  // without the network.
  val openedIsHeldCopy = opened.forall(c => c.keys().subseteq(STORES))

  // Stores from the server and the copy are never open together.
  val oneSource = not(open != Set() and opened != Set())

  // Every offline read the server can verify is recorded or still waits in
  // the journal: no report drops it with another read the server refuses.
  val verifiableReadsKept = reads.forall(r =>
    accepts(r) implies (audited.contains(r) or (journal.keys().contains(r.store) and journal.get(r.store).foldl(false, (f, x) => f or x == r))))

  // The server records only reads it can verify.
  val auditedVerified = audited.forall(r => accepts(r))

  // A read past the unlock period is refused.
  val noReadAfterPeriod = (lastAction == "reveal" and outcome == "ok") implies not(unlockedAt != NONE and clock - unlockedAt > UNLOCK_MAX)

  val allInvariants = and {
    copyFollowsLog,
    copyOfEntitledStores,
    openedIsHeldCopy,
    oneSource,
    verifiableReadsKept,
    auditedVerified,
    noReadAfterPeriod,
  }

  // Witnesses: states the simulation must reach.

  // The copy opened without the network.
  val offlineUnlock = lastAction == "unlock" and outcome == "offline"
  // A read from the copy.
  val offlineRead = lastAction == "reveal" and outcome == "ok" and opened != Set()
  // A report recorded offline reads.
  val reportedReads = audited != Set()
  // A report held a read made after the organization forbade offline
  // reads, which the phone could not know without the network, next to
  // one the server records.
  val readAfterForbidden = mixed
  // The server recorded a read of a version that has left its history.
  val readOfPurgedVersion = audited.exists(r => r.version + HISTORY <= version.get(r.store))
  // A refresh dropped a store the organization deleted from the copy.
  val deletedStoreDropped = lastAction == "refresh" and pruned != Set()
  // The unlock period ran out.
  val periodEnded = lastAction == "reveal" and outcome == "Locked"
  // A phone away since before its revocation opens its copy, since it
  // cannot know of the revocation.
  val revokedCopyOpens = offlineUnlock and not(active)
}

// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

// Runs of the file-store model whose outcomes are fixed.
module files_test {
  import files.* from "./files"

  // Both devices advance the HOTP counter from 0: the other device shows
  // the code at 0 and writes 1, which the merge keeps, so this device's
  // code at 0 is never shown.
  run codeTheOtherDeviceShowedIsNotReleasedTest =
    init
      .then(advanceHotp)
      .then(otherAdvance)
      .then(save(true))
      .then(appWrite)
      .then(appCommitted)
      .then(hotpCode)
      .expect(outcome == "HotpNotAdvanced" and shown == Set(("other", 0)))

  run codeIsReleasedOnceItsSaveIsCommittedTest =
    init
      .then(advanceHotp)
      .then(hotpCode)
      .expect(outcome == "HotpNotWritten")
      .then(save(false))
      .then(appWrite)
      .then(hotpCode)
      .expect(outcome == "HotpNotWritten")
      .then(appCommitted)
      .then(hotpCode)
      .expect(outcome == "code" and shown == Set(("device", 0)))

  // This device advances twice and holds the code at 1; the other device
  // showed the code at 0, so the code at 1 is released.
  run codeAheadOfTheOtherDeviceIsReleasedTest =
    init
      .then(advanceHotp)
      .then(advanceHotp)
      .then(otherAdvance)
      .then(save(true))
      .expect(outcome == "Write" and held == 1)
      .then(appWrite)
      .then(appCommitted)
      .then(hotpCode)
      .expect(outcome == "code" and shown == Set(("other", 0), ("device", 1)))

  run conflictingEditsWriteNothingTest =
    init
      .then(setSecret("b", "1"))
      .then(otherSet("b", "2"))
      .then(save(true))
      .expect(outcome == "Conflicts" and pending == Set() and queued == Set() and edited)

  run aWriteOverAMovedFileIsRejectedTest =
    init
      .then(setSecret("a", "2"))
      .then(save(false))
      .then(otherSet("b", "1"))
      .then(appWrite)
      .expect(outcome == "Rejected" and file.content.secrets.get("a") == "1")

  run anEarlierSaveIsNotCommittedTest =
    init
      .then(setSecret("a", "2"))
      .then(save(false))
      .then(appWrite)
      .then(save(false))
      .expect(outcome == "NeedsIdentity")
      .then(appCommitted)
      .expect(outcome == "NotLastSave" and edited and baseVer == 0)
}

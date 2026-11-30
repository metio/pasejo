// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

// Runs of the device model whose outcomes are fixed.
module device_test {
  import device.* from "./device"

  // The phone reads a value online, which goes into the copy, opens the
  // copy without the network, reads from it, and reports the read once the
  // network is back.
  run anOfflineReadIsReportedOnceOnlineTest =
    initWith(true)
      .then(unlock)
      .then(reveal("a"))
      .expect(copy == Map("a" -> 1))
      .then(setNetwork(false))
      .then(unlock)
      .expect(outcome == "offline")
      .then(reveal("a"))
      .expect(reads.size() == 1 and journal.get("a").length() == 1)
      .then(setNetwork(true))
      .then(unlock)
      .expect(outcome == "ok" and audited == reads and journal == Map())

  // The organization forbids offline reads while the phone is away. The
  // server refuses the read made after that, and still records the one
  // made before it in the same report.
  run aRefusedReadDoesNotDropTheOthersTest =
    initWith(true)
      .then(unlock)
      .then(reveal("a"))
      .then(setNetwork(false))
      .then(unlock)
      .then(reveal("a"))
      .then(setOfflineReads(false))
      .then(reveal("a"))
      .expect(reads.size() == 2 and journal.get("a").length() == 2)
      .then(setNetwork(true))
      .then(unlock)
      .expect(audited.size() == 1 and journal == Map() and copy == Map())

  // Another device writes the secret HISTORY times while the phone is
  // away, so the version the phone read leaves the server's history; the
  // read is still recorded.
  run aReadOfAnOldVersionIsReportedTest =
    initWith(true)
      .then(unlock)
      .then(reveal("a"))
      .then(setNetwork(false))
      .then(unlock)
      .then(reveal("a"))
      .then(write("a", HISTORY))
      .then(setNetwork(true))
      .then(unlock)
      .expect(audited.size() == 1 and version.get("a") == 1 + HISTORY)

  // A refresh that sees a store deleted drops it from the copy, so it
  // does not open without the network.
  run theCopyLosesADeletedStoreTest =
    initWith(true)
      .then(unlock)
      .then(reveal("a"))
      .then(reveal("b"))
      .expect(copy.keys() == Set("a", "b"))
      .then(deleteStore("a"))
      .then(refresh)
      .expect(copy.keys() == Set("b"))
      .then(setNetwork(false))
      .then(unlock)
      .expect(outcome == "offline")
      .then(reveal("a"))
      .expect(outcome == "NotFound")

  // The opened copy closes with the unlock period.
  run theCopyClosesWithThePeriodTest =
    initWith(true)
      .then(unlock)
      .then(reveal("a"))
      .then(setNetwork(false))
      .then(unlock)
      .then(tick)
      .then(tick)
      .then(reveal("a"))
      .expect(outcome == "ok")
      .then(tick)
      .then(reveal("a"))
      .expect(outcome == "Locked" and opened == Set())

  // The log grows after the unlock, and another device writes an index
  // naming the newer log head; the phone catches up with the log to read,
  // and keeps nothing because that log forbids offline reads.
  run aReadAfterTheLogGrewTest =
    initWith(true)
      .then(unlock)
      .then(setOfflineReads(false))
      .then(write("a", 1))
      .then(reveal("a"))
      .expect(outcome == "ok" and copy == Map())

  // Without offline reads nothing is kept, and without the network the
  // phone stays locked.
  run nothingIsKeptWhileOfflineReadsAreForbiddenTest =
    initWith(false)
      .then(unlock)
      .then(reveal("a"))
      .expect(outcome == "ok" and copy == Map())
      .then(setNetwork(false))
      .then(unlock)
      .expect(outcome == "Network" and open == STORES)

  // Revoking the phone ends its session. A phone that learns so drops its
  // session and no longer opens the copy without the network.
  run aPhoneToldItsSessionEndedKeepsItsCopyClosedTest =
    initWith(true)
      .then(unlock)
      .then(reveal("a"))
      .then(revoke)
      .then(refresh)
      .expect(outcome == "NotSignedIn" and not(session))
      .then(setNetwork(false))
      .then(unlock)
      .expect(outcome == "NotSignedIn" and opened == Set())

  // A phone away since before its revocation cannot know of it and opens
  // its copy, as any offline copy must.
  run aPhoneAwaySinceItsRevocationOpensItsCopyTest =
    initWith(true)
      .then(unlock)
      .then(reveal("a"))
      .then(setNetwork(false))
      .then(revoke)
      .then(unlock)
      .expect(outcome == "offline" and not(active))
}

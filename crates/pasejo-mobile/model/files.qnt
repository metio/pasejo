// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

// One store file opened by the mobile core (src/files.rs), the app that
// writes the bytes a save returns, and another device writing the same
// file, as a state machine.
//
// One step is one call into the core, one write by the app, or one write
// by the other device. The app writes a save's bytes only over the file
// version that save read (a git push that is not a fast-forward, or a
// document whose version moved, is rejected), and reports the bytes with
// `committed` only after it wrote them. tests/model_replay.rs replays
// traces of this machine against the real FileStores and compares the two
// after every step.
module files {
  // The secrets a store can hold and the values they take. A secret the
  // store does not hold has the value ABSENT. The store holds one HOTP entry,
  // whose counter is `counter`.
  pure val NAMES = Set("a", "b")
  pure val VALUES = Set("1", "2")
  pure val ABSENT = ""
  pure val CONFLICT = "!"
  pure val NONE = -1

  type Content = { secrets: str -> str, counter: int }

  // One encryption of a store. age encrypts to a fresh file key every time,
  // so two encryptions of the same store are different bytes; `ver` names
  // them.
  type Bytes = { ver: int, content: Content }

  // The event of the last step: `kind` names it, `name` and `value` are its
  // secret and value, `ver` the bytes it read, wrote or reported.
  type Step = { kind: str, name: str, value: str, ver: int }

  pure val START = { secrets: Map("a" -> "1", "b" -> ABSENT), counter: 0 }

  // The file.
  var file: Bytes
  // Every version the file has held.
  var history: Set[int]
  var nextVer: int

  // The core's open store: what it last read or wrote (`base`, `baseVer`),
  // the store with its edits, whether there are edits, the save it returned
  // and has not seen committed, and the HOTP code it holds back or has
  // released, named by the counter it was generated at.
  var base: Content
  var baseVer: int
  var store: Content
  var edited: bool
  var pending: Set[Bytes]
  var held: int
  var released: int

  // The app's write of the last save, with the file version the save read,
  // and every save the app wrote to the file.
  var queued: Set[{ bytes: Bytes, against: int }]
  var written: Set[Bytes]

  // Every HOTP code shown, by who showed it and the counter it belongs to.
  var shown: Set[(str, int)]

  var lastStep: Step
  // What the core answered, or what the app's write did.
  var outcome: str

  // The three-way merge of pasejo_store::merge for one secret: a side that
  // kept the ancestor's value takes the other side's, and two different
  // changes conflict.
  pure def mergeValue(b: str, o: str, t: str): str =
    if (o == t) o else if (o == b) t else if (t == b) o else CONFLICT

  // Counters only grow, so two changed counters both advanced, and the
  // merge takes the higher.
  pure def mergeCounter(b: int, o: int, t: int): int =
    if (o == t) o else if (o == b) t else if (t == b) o else if (o > t) o else t

  pure def merged(b: Content, o: Content, t: Content): Content = {
    secrets: NAMES.mapBy(n => mergeValue(b.secrets.get(n), o.secrets.get(n), t.secrets.get(n))),
    counter: mergeCounter(b.counter, o.counter, t.counter),
  }

  pure def conflicting(c: Content): bool = NAMES.exists(n => c.secrets.get(n) == CONFLICT)

  action keepFile = all { file' = file, history' = history, nextVer' = nextVer }

  action keepDevice = all {
    base' = base, baseVer' = baseVer, store' = store, edited' = edited,
    pending' = pending, held' = held, released' = released,
  }

  action keepApp = all { queued' = queued, written' = written }

  // The core refuses the call and changes nothing.
  action refuse(reason: str): bool = all {
    keepFile, keepDevice, keepApp, shown' = shown, outcome' = reason,
  }

  // An edit of the store, which the core refuses while a save is not
  // committed.
  action edit(changed: Content, h: int, r: int): bool =
    if (pending != Set()) refuse("SaveNotWritten")
    else all {
      store' = changed, edited' = true, held' = h, released' = r,
      base' = base, baseVer' = baseVer, pending' = pending,
      keepFile, keepApp, shown' = shown, outcome' = "ok",
    }

  action init = all {
    file' = { ver: 0, content: START }, history' = Set(0), nextVer' = 1,
    base' = START, baseVer' = 0, store' = START, edited' = false,
    pending' = Set(), held' = NONE, released' = NONE,
    queued' = Set(), written' = Set(), shown' = Set(),
    lastStep' = { kind: "open", name: "", value: "", ver: 0 }, outcome' = "ok",
  }

  action setSecret(n: str, v: str): bool = all {
    lastStep' = { kind: "setSecret", name: n, value: v, ver: NONE },
    edit({ ...store, secrets: store.secrets.set(n, v) }, held, released),
  }

  action removeSecret(n: str): bool = all {
    lastStep' = { kind: "removeSecret", name: n, value: "", ver: NONE },
    if (store.secrets.get(n) == ABSENT) refuse("NotFound")
    else edit({ ...store, secrets: store.secrets.set(n, ABSENT) }, held, released),
  }

  // The code at the current counter is held back, and the counter advances.
  action advanceHotp: bool = all {
    lastStep' = { kind: "advanceHotp", name: "", value: "", ver: NONE },
    edit({ ...store, counter: store.counter + 1 }, store.counter, NONE),
  }

  action hotpCode: bool = all {
    lastStep' = { kind: "hotpCode", name: "", value: "", ver: NONE },
    if (released != NONE) all {
      keepFile, keepDevice, keepApp,
      shown' = shown.union(Set(("device", released))), outcome' = "code",
    }
    else if (held != NONE) refuse("HotpNotWritten")
    else refuse("HotpNotAdvanced"),
  }

  // The core encrypts `target`, keeping held code `h`, and the app queues
  // the write over the file version the save read.
  action write(target: Content, h: int): bool = all {
    pending' = Set({ ver: nextVer, content: target }),
    queued' = Set({ bytes: { ver: nextVer, content: target }, against: file.ver }),
    nextVer' = nextVer + 1,
    file' = file, history' = history, written' = written,
    base' = base, baseVer' = baseVer, store' = store, edited' = edited,
    held' = h, released' = released, shown' = shown, outcome' = "Write",
  }

  // A save that writes nothing also forgets the save before it.
  action saveNothing(reason: str): bool = all {
    pending' = Set(), outcome' = reason,
    keepFile, keepApp, shown' = shown,
    base' = base, baseVer' = baseVer, store' = store, edited' = edited,
    held' = held, released' = released,
  }

  action save(withIdentity: bool): bool = all {
    lastStep' = { kind: "save", name: "", value: if (withIdentity) "identity" else "", ver: file.ver },
    if (not(edited)) saveNothing("Unchanged")
    else if (file.ver == baseVer) write(store, held)
    else if (not(withIdentity)) saveNothing("NeedsIdentity")
    else if (conflicting(merged(base, store, file.content))) saveNothing("Conflicts")
    // A file whose counter reached the edits' was written by a device that
    // showed the held code's counter.
    else write(merged(base, store, file.content), if (file.content.counter >= store.counter) NONE else held),
  }

  action appWrite: bool = all {
    queued != Set(),
    nondet q = queued.oneOf()
    all {
      lastStep' = { kind: "write", name: "", value: "", ver: q.bytes.ver },
      if (file.ver == q.against) all {
        file' = q.bytes, history' = history.union(Set(q.bytes.ver)),
        written' = written.union(Set(q.bytes)), outcome' = "Written",
      } else all {
        file' = file, history' = history, written' = written, outcome' = "Rejected",
      },
      queued' = Set(), nextVer' = nextVer, keepDevice, shown' = shown,
    },
  }

  // The app gives up on its write: the process ended, the network failed.
  action appDrop: bool = all {
    queued != Set(),
    lastStep' = { kind: "drop", name: "", value: "", ver: NONE },
    queued' = Set(), written' = written,
    keepFile, keepDevice, shown' = shown, outcome' = "Dropped",
  }

  // The app reports bytes it wrote; only the last save's are taken.
  action appCommitted: bool = all {
    written != Set(),
    nondet b = written.oneOf()
    all {
      lastStep' = { kind: "committed", name: "", value: "", ver: b.ver },
      if (pending == Set(b)) all {
        released' = if (held != NONE) held else released,
        held' = NONE,
        base' = b.content, baseVer' = b.ver, store' = b.content, edited' = false, pending' = Set(),
        keepFile, keepApp, shown' = shown, outcome' = "ok",
      }
      else refuse("NotLastSave"),
    },
  }

  action refresh: bool = all {
    lastStep' = { kind: "refresh", name: "", value: "", ver: file.ver },
    if (not(edited) and pending == Set() and file.ver != baseVer) all {
      base' = file.content, baseVer' = file.ver, store' = file.content,
      edited' = edited, pending' = pending, held' = held, released' = released,
      keepFile, keepApp, shown' = shown, outcome' = "ok",
    }
    else refuse("same"),
  }

  // The core locks and opens the file again: edits, held and released
  // codes are gone.
  action reopen: bool = all {
    lastStep' = { kind: "reopen", name: "", value: "", ver: file.ver },
    base' = file.content, baseVer' = file.ver, store' = file.content, edited' = false,
    pending' = Set(), held' = NONE, released' = NONE,
    keepFile, keepApp, shown' = shown, outcome' = "ok",
  }

  // The other device writes the file in one go, as the CLI does under its
  // store lock.
  action otherSet(n: str, v: str): bool = all {
    file.content.secrets.get(n) != v,
    lastStep' = { kind: "otherSet", name: n, value: v, ver: nextVer },
    file' = { ver: nextVer, content: { ...file.content, secrets: file.content.secrets.set(n, v) } },
    history' = history.union(Set(nextVer)), nextVer' = nextVer + 1,
    keepDevice, keepApp, shown' = shown, outcome' = "ok",
  }

  // The other device shows the code at the file's counter and writes the
  // advanced counter.
  action otherAdvance: bool = all {
    lastStep' = { kind: "otherAdvance", name: "", value: "", ver: nextVer },
    file' = { ver: nextVer, content: { ...file.content, counter: file.content.counter + 1 } },
    history' = history.union(Set(nextVer)), nextVer' = nextVer + 1,
    keepDevice, keepApp, shown' = shown.union(Set(("other", file.content.counter))), outcome' = "ok",
  }

  action step = {
    nondet n = NAMES.oneOf()
    nondet v = VALUES.oneOf()
    nondet w = VALUES.union(Set(ABSENT)).oneOf()
    nondet withIdentity = Set(true, false).oneOf()
    any {
      setSecret(n, v),
      removeSecret(n),
      advanceHotp,
      hotpCode,
      save(withIdentity),
      appWrite,
      appDrop,
      appCommitted,
      refresh,
      reopen,
      otherSet(n, w),
      otherAdvance,
    }
  }

  // No HOTP code is shown by both devices: a server accepts each counter
  // once, so the second showing would be refused or replay the first.
  val noCodeShownTwice = shown.forall(s => s._1 == "device" implies not(shown.contains(("other", s._2))))

  // Every code shown belongs to a counter the file has moved past.
  val shownCodesAreSpent = shown.forall(s => s._2 < file.content.counter)

  // A released code's advanced counter is in the file.
  val releasedIsWritten = released == NONE or released < file.content.counter

  // The core's base is a version the file held.
  val baseWasInFile = history.contains(baseVer)

  // A store without edits is what the core last read or wrote.
  val cleanWithoutEdits = edited or store == base

  // At most one save waits to be committed, and edits wait with it.
  val pendingIsOneSave = pending.size() <= 1 and (pending != Set() implies edited)

  // Situations worth reaching. `npm run simulate` counts the random runs
  // reaching each (`--witnesses`), and traces.sh writes one trace that
  // stops at the first state where each holds, for the replay.

  // This device showed a HOTP code.
  val releasedCode = shown.exists(s => s._1 == "device")

  // A save merged a file another device changed.
  val mergedSave = lastStep.kind == "save" and outcome == "Write" and lastStep.ver != baseVer

  // A merge found the file's counter at or past the edits' and dropped the
  // held code.
  val overtakenCode = mergedSave and store.counter > base.counter and file.content.counter >= store.counter

  val conflicted = outcome == "Conflicts"
  val neededIdentity = outcome == "NeedsIdentity"
  val rejectedWrite = outcome == "Rejected"
  val staleReport = lastStep.kind == "committed" and outcome == "NotLastSave"
  val heldBack = outcome == "HotpNotWritten"
  val refreshed = lastStep.kind == "refresh" and outcome == "ok"

  val allInvariants = and {
    noCodeShownTwice,
    shownCodesAreSpent,
    releasedIsWritten,
    baseWasInFile,
    cleanWithoutEdits,
    pendingIsOneSave,
  }
}

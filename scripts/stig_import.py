#!/usr/bin/env python3
# Copyright 2026 Maxwell McCormick
# SPDX-License-Identifier: Apache-2.0
"""Import a DISA STIG into a coverage CSV (dev-only, stdlib only).

Usage:
    python3 scripts/stig_import.py <stig.zip> -o docs/stig/win11.csv
    python3 scripts/stig_import.py --self-test

Merge rules: rows are keyed on vuln_id (stable across releases; rule_id's
r<rev> suffix changes every revision). The machine columns are refreshed on
every import and the hand-written columns are kept. New rules arrive with an
empty status. Rules dropped from the release become "Removed" and keep their
notes. A removed rule that returns goes back to an empty status. Any
structural surprise aborts before anything is written, because a parse that
found nothing must never be read as "every rule was dropped".
"""
from __future__ import annotations

import argparse
import csv
import os
import sys
import tempfile
import unittest
import zipfile
import xml.etree.ElementTree as ET

XCCDF_NS = "http://checklists.nist.gov/xccdf/1.1"
COLUMNS = ["vuln_id", "rule_id", "stig_id", "severity", "title",
           "status", "covered_by", "issue", "note"]
MACHINE_COLUMNS = COLUMNS[:5]
HAND_COLUMNS = COLUMNS[5:]
SEVERITY = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}
REMOVED = "Removed"


class StigImportError(Exception):
    """A user-facing failure; nothing has been written."""


def read_xccdf_bytes(path: str) -> bytes:
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                members = [n for n in zf.namelist()
                           if n.endswith("_Manual-xccdf.xml")]
                if len(members) != 1:
                    raise StigImportError(
                        "%s: expected exactly one *_Manual-xccdf.xml, found %d"
                        % (path, len(members)))
                return zf.read(members[0])
        with open(path, "rb") as f:
            return f.read()
    except OSError as e:
        raise StigImportError("cannot read %s: %s" % (path, e))


def parse_rules(data: bytes) -> dict:
    # DISA XCCDF has no DTD; etree expands internal entities, so refuse them.
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise StigImportError("input contains a DOCTYPE or ENTITY declaration")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        raise StigImportError("XML parse error: %s" % e)
    want = "{%s}Benchmark" % XCCDF_NS
    if root.tag != want:
        raise StigImportError("root element is %s, expected %s (XCCDF 1.1)"
                              % (root.tag, want))
    ns = "{%s}" % XCCDF_NS
    rules: dict = {}
    seen_stig: set = set()
    for g in root.iter(ns + "Group"):
        found = g.findall(ns + "Rule")
        if not found:
            continue
        if len(found) > 1:
            raise StigImportError("group %s has %d rules" % (g.get("id"), len(found)))
        rule = found[0]
        vid = (g.get("id") or "").strip()
        if not vid:
            raise StigImportError("a Group has no id")
        rule_id = (rule.get("id") or "").strip()
        sev = (rule.get("severity") or "").strip()
        stig_id = (rule.findtext(ns + "version") or "").strip()
        title = " ".join((rule.findtext(ns + "title") or "").split())
        for name, val in (("rule_id", rule_id), ("severity", sev),
                          ("stig_id", stig_id), ("title", title)):
            if not val:
                raise StigImportError("%s: empty %s" % (vid, name))
        if sev not in SEVERITY:
            raise StigImportError("%s: unknown severity %r" % (vid, sev))
        if vid in rules:
            raise StigImportError("duplicate vuln_id %s" % vid)
        if stig_id in seen_stig:
            raise StigImportError("duplicate stig_id %s" % stig_id)
        seen_stig.add(stig_id)
        rules[vid] = {"vuln_id": vid, "rule_id": rule_id, "stig_id": stig_id,
                      "severity": SEVERITY[sev], "title": title}
    if not rules:
        raise StigImportError("no rules found")
    return rules


def read_csv(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        if header != COLUMNS:
            raise StigImportError("%s: header %r does not match %r"
                                  % (path, header, COLUMNS))
        out: dict = {}
        for n, row in enumerate(reader, 2):
            if len(row) != len(COLUMNS):
                raise StigImportError("%s line %d: %d cells, expected %d"
                                      % (path, n, len(row), len(COLUMNS)))
            r = dict(zip(COLUMNS, row))
            if r["vuln_id"] in out:
                raise StigImportError("%s: duplicate vuln_id %s"
                                      % (path, r["vuln_id"]))
            out[r["vuln_id"]] = r
    return out


def merge(existing: dict, imported: dict):
    stats = {"added": 0, "kept": 0, "removed": 0, "returned": 0}
    rows = []
    for vid, new in imported.items():
        row = dict(new)
        old = existing.get(vid)
        if old is None:
            for c in HAND_COLUMNS:
                row[c] = ""
            stats["added"] += 1
        else:
            for c in HAND_COLUMNS:
                row[c] = old[c]
            if old["status"] == REMOVED:
                row["status"] = ""
                stats["returned"] += 1
            else:
                stats["kept"] += 1
        rows.append(row)
    for vid, old in existing.items():
        if vid in imported:
            continue
        row = dict(old)
        if row["status"] != REMOVED:
            stats["removed"] += 1
        row["status"] = REMOVED
        rows.append(row)
    rows.sort(key=lambda r: (r["stig_id"], r["vuln_id"]))
    return rows, stats


def write_csv(path: str, rows: list) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile("w", dir=parent, delete=False,
                                         encoding="utf-8", newline="",
                                         suffix=".tmp") as f:
            tmp = f.name
            w = csv.writer(f, lineterminator="\n")
            w.writerow(COLUMNS)
            for r in rows:
                w.writerow([r[c] for c in COLUMNS])
        os.replace(tmp, path)
    except BaseException:
        if tmp and os.path.exists(tmp):
            os.remove(tmp)
        raise


def import_stig(source: str, output: str) -> dict:
    imported = parse_rules(read_xccdf_bytes(source))
    existing = read_csv(output)
    rows, stats = merge(existing, imported)
    write_csv(output, rows)
    stats["total"] = len(rows)
    return stats


# ---------------------------------------------------------------- self-test

def make_xccdf(rules, ns=XCCDF_NS) -> bytes:
    from xml.sax.saxutils import escape, quoteattr
    parts = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<Benchmark xmlns="%s" id="Fixture_STIG">' % ns]
    for vid, rid, sid, sev, title in rules:
        parts.append(
            "<Group id=%s><title>SRG-OS-000480-GPOS-00227</title>"
            "<Rule id=%s severity=%s><version>%s</version><title>%s</title>"
            "</Rule></Group>"
            % (quoteattr(vid), quoteattr(rid), quoteattr(sev), sid, escape(title)))
    parts.append("</Benchmark>")
    return "\n".join(parts).encode("utf-8")


V1 = [
    ("V-1001", "SV-1001r1_rule", "FIX-00-000020", "high",
     'Titles may contain commas, and "quotes".'),
    ("V-1002", "SV-1002r1_rule", "FIX-00-000010", "medium", "Second rule."),
    ("V-1003", "SV-1003r1_rule", "FIX-AU-000005", "low", "Third rule."),
]
ZIP_MEMBER = "Fixture_Manual_STIG/U_Fixture_STIG_V1R1_Manual-xccdf.xml"


class StigImportTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.dir = self._td.name
        self.out = os.path.join(self.dir, "out.csv")

    def src(self, rules=V1, ns=XCCDF_NS, data=None):
        p = os.path.join(self.dir, "src.xml")
        with open(p, "wb") as f:
            f.write(data if data is not None else make_xccdf(rules, ns))
        return p

    def run_import(self, rules=V1):
        return import_stig(self.src(rules), self.out)

    def raw(self):
        with open(self.out, "rb") as f:
            return f.read()

    def set_hand(self, vid, **cols):
        rows = read_csv(self.out)
        rows[vid].update(cols)
        write_csv(self.out, sorted(rows.values(),
                                   key=lambda r: (r["stig_id"], r["vuln_id"])))

    def test_fresh_import_writes_one_row_per_rule_sorted_by_stig_id(self):
        self.run_import()
        with open(self.out, encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual([r["stig_id"] for r in rows],
                         ["FIX-00-000010", "FIX-00-000020", "FIX-AU-000005"])
        for r in rows:
            for c in HAND_COLUMNS:
                self.assertEqual(r[c], "")

    def test_severity_maps_to_cat_levels(self):
        self.run_import()
        r = read_csv(self.out)
        self.assertEqual(r["V-1001"]["severity"], "CAT I")
        self.assertEqual(r["V-1002"]["severity"], "CAT II")
        self.assertEqual(r["V-1003"]["severity"], "CAT III")

    def test_titles_with_commas_and_quotes_round_trip(self):
        self.run_import()
        self.assertEqual(read_csv(self.out)["V-1001"]["title"], V1[0][4])

    def test_title_whitespace_is_collapsed_to_one_line(self):
        rules = [V1[0], V1[1], ("V-1003", "SV-1003r1_rule", "FIX-AU-000005",
                                "low", "Wrapped\n    title  here.")]
        self.run_import(rules)
        self.assertEqual(read_csv(self.out)["V-1003"]["title"],
                         "Wrapped title here.")
        self.assertEqual(self.raw().count(b"\n"), 4)

    def test_output_uses_lf_line_endings_and_the_exact_header(self):
        self.run_import()
        raw = self.raw()
        self.assertNotIn(b"\r", raw)
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        self.assertEqual(raw.split(b"\n")[0].decode(), ",".join(COLUMNS))

    def test_reimport_keeps_hand_written_columns(self):
        self.run_import()
        self.set_hand("V-1002", status="Covered", covered_by="a::b",
                      issue="#1", note="n")
        self.run_import()
        r = read_csv(self.out)["V-1002"]
        self.assertEqual((r["status"], r["covered_by"], r["issue"], r["note"]),
                         ("Covered", "a::b", "#1", "n"))

    def test_reimport_refreshes_machine_columns_from_the_new_release(self):
        self.run_import()
        self.set_hand("V-1002", status="Gap", note="n")
        v2 = [V1[0], ("V-1002", "SV-1002r2_rule", "FIX-00-000010", "high",
                      "New title."), V1[2]]
        self.run_import(v2)
        r = read_csv(self.out)["V-1002"]
        self.assertEqual((r["rule_id"], r["severity"], r["title"]),
                         ("SV-1002r2_rule", "CAT I", "New title."))
        self.assertEqual((r["status"], r["note"]), ("Gap", "n"))

    def test_new_rules_arrive_with_an_empty_status(self):
        self.run_import()
        stats = self.run_import(V1 + [("V-1004", "SV-1004r1_rule",
                                       "FIX-00-000030", "low", "Fourth.")])
        self.assertEqual(stats["added"], 1)
        self.assertEqual(read_csv(self.out)["V-1004"]["status"], "")

    def test_dropped_rules_are_marked_removed_and_keep_their_notes(self):
        self.run_import()
        self.set_hand("V-1003", status="Gap", note="x")
        stats = self.run_import(V1[:2])
        r = read_csv(self.out)["V-1003"]
        self.assertEqual((r["status"], r["note"], r["stig_id"]),
                         (REMOVED, "x", "FIX-AU-000005"))
        self.assertEqual(stats["removed"], 1)

    def test_a_removed_rule_that_returns_needs_triage_again(self):
        self.run_import()
        self.set_hand("V-1003", status="Gap", note="x")
        self.run_import(V1[:2])
        stats = self.run_import(V1)
        r = read_csv(self.out)["V-1003"]
        self.assertEqual((r["status"], r["note"]), ("", "x"))
        self.assertEqual(stats["returned"], 1)

    def test_reimporting_the_same_release_is_byte_identical(self):
        self.run_import()
        first = self.raw()
        stats = self.run_import()
        self.assertEqual(first, self.raw())
        self.assertEqual((stats["added"], stats["removed"]), (0, 0))

    def test_reads_the_manual_xccdf_from_inside_a_zip(self):
        z = os.path.join(self.dir, "src.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr(ZIP_MEMBER, make_xccdf(V1))
            zf.writestr("Fixture_Manual_STIG/readme.pdf", b"%PDF decoy")
        self.assertEqual(import_stig(z, self.out)["total"], 3)

    def test_a_zip_without_a_manual_xccdf_is_rejected(self):
        z = os.path.join(self.dir, "src.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("readme.pdf", b"%PDF")
        with self.assertRaises(StigImportError):
            import_stig(z, self.out)
        self.assertFalse(os.path.exists(self.out))

    def test_wrong_namespace_is_rejected_rather_than_importing_nothing(self):
        self.run_import()
        before = self.raw()
        p = self.src(ns="http://checklists.nist.gov/xccdf/1.2")
        with self.assertRaises(StigImportError):
            import_stig(p, self.out)
        self.assertEqual(before, self.raw())

    def test_unknown_severity_is_rejected(self):
        bad = [("V-1001", "SV-1001r1_rule", "FIX-00-000020", "critical", "T")]
        with self.assertRaises(StigImportError) as cm:
            self.run_import(bad)
        self.assertIn("V-1001", str(cm.exception))

    def test_existing_csv_with_a_different_header_is_rejected(self):
        hdr = ",".join(c for c in COLUMNS if c != "issue") + "\n"
        with open(self.out, "w", encoding="utf-8", newline="") as f:
            f.write(hdr)
        with self.assertRaises(StigImportError):
            self.run_import()
        self.assertEqual(self.raw(), hdr.encode())

    def test_doctype_is_rejected(self):
        data = b'<!DOCTYPE x [<!ENTITY a "b">]>' + make_xccdf(V1)
        with self.assertRaises(StigImportError):
            parse_rules(data)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Import a DISA STIG into a CSV.")
    ap.add_argument("source", nargs="?", help="STIG zip or *_Manual-xccdf.xml")
    ap.add_argument("-o", "--output", help="CSV to create or update")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        suite = unittest.TestLoader().loadTestsFromTestCase(StigImportTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    if not args.source or not args.output:
        ap.error("source and -o/--output are required")
    try:
        s = import_stig(args.source, args.output)
    except StigImportError as e:
        print("stig_import: error: %s" % e, file=sys.stderr)
        return 2
    print("%s: %d rules (%d added, %d kept, %d returned, %d newly removed)"
          % (args.output, s["total"], s["added"], s["kept"], s["returned"],
             s["removed"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

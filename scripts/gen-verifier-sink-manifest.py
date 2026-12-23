#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gen-verifier-sink-manifest.py — generate the IAST agent sink manifest from the
single source of truth (audit/data/audit-registry.json).

Why: the agent's instrumentation table used to be hand-maintained per finding
(case-by-case). This generator turns the registry's `sinks` rules (kind=sink)
into a deterministic TSV manifest (class\tmethod\tlabel) that the agent loads
at premain, so EVERY registry sink becomes a dynamic probe point — new target
projects are covered without touching agent code.

Usage:  python scripts/gen-verifier-sink-manifest.py [--out verifier/agent/src/verifier-sinks.tsv]
Prints a coverage report: registry rules -> parseable -> after exclusions -> manifest entries.
"""

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_REGISTRY = os.path.join(ROOT, "audit", "data", "audit-registry.json")
DEFAULT_OUT = os.path.join(ROOT, "verifier", "agent", "src", "verifier-sinks.tsv")

# Interface / abstract-only packages: their methods dispatch to a concrete
# implementation class, so instrumenting the interface itself never fires.
# The registry also carries the concrete impl entries (e.g. com.mysql.jdbc.StatementImpl),
# which ARE kept. JDK interfaces (java.sql.Statement) are intentionally dropped.
# Internal (slash) form of interface-only packages: their methods dispatch to a
# concrete implementation class, so instrumenting the interface itself never
# fires. The registry also carries the concrete impl entries (e.g.
# com.mysql.jdbc.StatementImpl), which ARE kept. JDK interfaces
# (java.sql.Statement) are intentionally dropped.
INTERFACE_PREFIXES = (
    "java/sql/",
    "javax/sql/",
    "javax/servlet/",
    "javax/ws/rs/",
    "javax/xml/",
    "java/xml/",
    "java/net/http/",      # HttpClient is interface-based
    "org/springframework/",# heavily interface/AOP-proxy based
    "org/slf4j/",
    "org/apache/commons/fileupload/",  # FileItem/FileUpload are interfaces
    "org/thymeleaf/",      # interfaces/abstract in the EL paths
)

# Sinks that fire on nearly every object allocation with zero taint signal:
# instrumenting them floods the trace buffer (10k cap) before any payload runs.
# File.<init> is excluded because real I/O happens at FileInputStream /
# Files.readAllBytes / FileOutputStream, which are separately instrumented.
HOT_NOISE = {
    ("java/io/File", "<init>"),
}

# JDK core (rt.jar) packages: the agent's hand-written bootstrap table already
# covers the JDK sinks worth probing (Runtime.exec, ProcessBuilder.start,
# FileInputStream/OutputStream/Reader/Writer, URL.openConnection,
# InitialContext.lookup, XMLDecoder, ObjectInputStream, DriverManager, Files,
# Paths, javax.servlet.http.Cookie, ...). Transforming rt.jar classes at
# class-load time is fragile on JDK8 (observed: `java.lang.instrument
# ASSERTION FAILED: transform method call failed` + `Could not initialize
# class java.util.HashSet` when Spring Boot's locale-provider cascade loads
# HashSet while our transformer runs — Temurin 8u504). The manifest therefore
# covers app/third-party classes only (com.mysql.*, com.alibaba.*, ...), which
# is exactly where per-project coverage without case-by-case code lives.
JDK_CORE_PREFIXES = (
    "java/",
    "javax/",
    "sun/",
    "jdk/",
    "com/sun/",
    "com/ibm/",
    "org/w3c/",
    "org/xml/",
    "org/ietf/",
    "org/omg/",
    "org/jcp/",
)

# symbol shape: class(.class)*.method[(params...)]  — params are stripped.
# method may be a plain name or a constructor ("<init>", e.g. java.io.File.<init>).
SYMBOL_RE = re.compile(r"^([A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+)\.(<init>|[A-Za-z_$][\w$]*)(\(.*\))?$")

# Concrete classes that live under interface-heavy packages but ARE
# instrumentable (the agent transforms the class itself, not the interface).
KEEP_CLASSES = {
    "javax/servlet/http/Cookie",  # javax.servlet.* is dropped as interface-only;
}                                 # Cookie is a concrete class with a ctor sink


def parse_symbol(sym):
    """Returns (internal_class, method) or None. Handles ctor symbols ('.<init>')."""
    m = SYMBOL_RE.match(sym.strip())
    if not m:
        return None
    cls, method = m.group(1), m.group(3)
    if not cls or not method:
        return None
    return cls.replace(".", "/"), method


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", default=DEFAULT_REGISTRY)
    ap.add_argument("--out", default=DEFAULT_OUT)
    args = ap.parse_args()

    with open(args.registry, encoding="utf-8") as f:
        reg = json.load(f)

    sinks = reg.get("sinks", {})
    java = [e for e in sinks.get("java", []) if isinstance(e, dict)]

    total = sum(1 for e in java if e.get("kind") == "sink")
    parsed = []
    for e in java:
        if e.get("kind") != "sink":
            continue
        p = parse_symbol(str(e.get("symbol") or ""))
        if p:
            parsed.append((p[0], p[1], e.get("cweId") or ""))

    kept = []
    dropped_iface = 0
    dropped_noise = 0
    dropped_jdk = 0
    seen = set()
    for cls, method, cwe in parsed:
        key = (cls, method)
        if key in seen:
            continue
        if cls.startswith(INTERFACE_PREFIXES) and cls not in KEEP_CLASSES:
            dropped_iface += 1
            continue
        if cls.startswith(JDK_CORE_PREFIXES) and cls not in KEEP_CLASSES:
            dropped_jdk += 1
            continue
        if key in HOT_NOISE:
            dropped_noise += 1
            continue
        seen.add(key)
        short = cls.rsplit("/", 1)[-1]
        label = "%s:%s.%s" % (cwe, short, method)
        kept.append((cls, method, label))

    kept.sort()
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("# generated by scripts/gen-verifier-sink-manifest.py - do not edit\n")
        f.write("# format: internalClass\\tmethod\\tlabel\n")
        for cls, method, label in kept:
            f.write("%s\t%s\t%s\n" % (cls, method, label))

    print("registry java sink rules           : %d" % total)
    print("parseable class.method             : %d" % len(parsed))
    print("  dropped interface-only packages  : %d" % dropped_iface)
    print("  dropped JDK core (hand-written)  : %d" % dropped_jdk)
    print("  dropped hot-noise sinks          : %d" % dropped_noise)
    print("manifest entries written           : %d -> %s" % (len(kept), args.out))
    print("per-CWE coverage:")
    by_cwe = {}
    for _, _, label in kept:
        cwe = label.split(":", 1)[0]
        by_cwe[cwe] = by_cwe.get(cwe, 0) + 1
    for cwe in sorted(by_cwe, key=lambda k: -by_cwe[k]):
        print("  %-10s %4d" % (cwe, by_cwe[cwe]))


if __name__ == "__main__":
    sys.exit(main())

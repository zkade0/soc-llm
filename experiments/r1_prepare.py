#!/usr/bin/env python3
"""Prepare R1's teacher job (V8-PLAN.md R1: the cloud model labels behavioural profiles; a local student learns them).
Writes only under datasets/v8/<event>/:
  teacher_sample.jsonl  profiles to label: every host the behaviour rules alarm on, plus a seeded random sample of
                        the rest (normal / scoring-engine?), from r3.py's bg_profiles.jsonl
  events_all.jsonl.gz   the event's events as one gzip (content highlights for profile_triage.py)
Then the cloud labelling itself is run by Kaden (cloud calls are gated; see profile_triage.py), from the MAIN folder
so its .env is found:
  for e in quals invitationals2 invitationals3 invitationals4 invitationals5 invitationals6; do
    ./profile_triage.py datasets/v8/$e/teacher_sample.jsonl --events datasets/v8/$e/events_all.jsonl.gz --score; done
  -> datasets/v8/<event>/teacher_sample_verdict_deepseek-v4-1-flash.jsonl

  ./r1_prepare.py [--base datasets] [--rest 300]"""
import argparse, glob, json, os, random, shutil, sys

EVENTS = ["quals", "invitationals2", "invitationals3", "invitationals4", "invitationals5", "invitationals6"]
ALARM = {"scan?", "flood/DoS?", "exfil?", "beacon/C2?"}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default="datasets"); ap.add_argument("--rest", type=int, default=300)
    a = ap.parse_args()
    tot = 0
    for e in EVENTS:
        v8 = os.path.join(a.base, "v8", e)
        bg = [json.loads(l) for l in open(os.path.join(v8, "bg_profiles.jsonl"))]
        alarm = [p for p in bg if p["behavior"] in ALARM]
        rest = [p for p in bg if p["behavior"] not in ALARM]
        pick = alarm + random.Random(f"r1/{e}").sample(rest, min(a.rest, len(rest)))
        with open(os.path.join(v8, "teacher_sample.jsonl"), "w") as f:
            f.writelines(json.dumps(p) + "\n" for p in pick)
        out = os.path.join(v8, "events_all.jsonl.gz")
        if not os.path.exists(out):
            srcs = sorted(glob.glob(os.path.join(a.base, e, "events", "*.jsonl.gz"))) or [os.path.join(a.base, e, "events.jsonl.gz")]
            with open(out + ".part", "wb") as fo:  # concatenated gzip members read back as one stream
                for s in srcs:
                    with open(s, "rb") as fi:
                        shutil.copyfileobj(fi, fo)
            os.rename(out + ".part", out)
        tot += len(pick)
        print(f"{e:<16}{len(bg):>6} profiles -> {len(alarm):>4} alarms + {len(pick) - len(alarm):>4} sampled = {len(pick):>4} to label")
    print(f"total {tot} cloud calls (~${tot * 0.00021:.2f} metered; $0 on the opencode-go subscription)")


if __name__ == "__main__":
    sys.exit(main())

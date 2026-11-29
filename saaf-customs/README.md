# SAAF Customs implementation

The maintained usage, security limits, standards and CI documentation is in the
[repository README](../README.md). This directory retains the original skill and
test paths for compatibility.

From this directory, run the offline fixtures with:

```bash
python3 -I -m unittest discover -s tests -v
```

From repository root, use `saaf-customs/tests` instead. The scanner lives at
`skills/saaf-customs/scripts/customs.py` relative to this directory.

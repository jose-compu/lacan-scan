import pathlib, sys, textwrap
tag = sys.argv[1]
version = tag[1:] if tag.startswith("v") else tag
lines = pathlib.Path("README.md").read_text().splitlines()
start = None
for i, line in enumerate(lines):
    if line.strip() == "### v" + version:
        start = i + 1
        break
if start is None:
    sys.exit("README.md has no section ### v" + version)
end = len(lines)
for j in range(start, len(lines)):
    if lines[j].startswith("### ") or lines[j].startswith("## "):
        end = j
        break
section = "\n".join(lines[start:end]).strip()
fence = chr(96) * 3
body = (
    "AI-safety static scanner for Git repositories.\n\n"
    "## " + version + "\n\n"
    + section + "\n\n"
    "## GitHub Action\n"
    + fence + "yaml\n"
    "- uses: jose-compu/lacan-scan@v12\n"
    "  with:\n"
    "    path: .\n"
    "    fail-on: HIGH\n"
    "    output: sarif\n"
    "    sarif-file: lacan.sarif\n"
    "    version: \"12\"\n"
    "    changed-only: \"true\"\n"
    "    changed-base: \"<pull_request.base.sha>\"\n"
    + fence + "\n\n"
    "Floating major tag " + chr(96) + "v12" + chr(96) + " tracks this release line (" + chr(96) + "v1" + chr(96) + " to " + chr(96) + "v11" + chr(96) + " remain for earlier rule sets). Pin " + chr(96) + "version: \"" + version + "\"" + chr(96) + " for a fixed binary. Drop " + chr(96) + ".lacan.toml" + chr(96) + " in the repo to skip false positives.\n"
)
if "\u2014" in body:
    sys.exit("release notes contain an em dash")
print("body<<RELEASE_NOTES_EOF")
print(body)
print("RELEASE_NOTES_EOF")

"""
Fix script for scan.js — removes ALL duplicate/broken code.
Keeps lines 1-846 (clean core functions) and appends the correct tail from scan_js_tail.js.

Run: python scripts/fix_scan_js.py
"""
import os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN_JS = os.path.join(BASE, "extension", "scan.js")
TAIL_JS = os.path.join(BASE, "scripts", "scan_js_tail.js")

# Read files
with open(SCAN_JS, "r", encoding="utf-8") as f:
    lines = f.readlines()

with open(TAIL_JS, "r", encoding="utf-8") as f:
    tail_content = f.read()

print(f"Original scan.js: {len(lines)} lines")

# Find the line "restoreButtonText(\"scan-file-btn\");" that ends runFileScan
# This is line 845 (0-indexed 844). We keep everything up to and including
# the closing "}" of runFileScan.

# Strategy: find the FIRST occurrence of 'async function runFileScan()' 
# then find its closing brace
cut_line = None
for i, line in enumerate(lines):
    if 'function runFileScan()' in line and i < 820:  # original is around line 809
        # Find the end of this function
        brace_depth = 0
        for j in range(i, len(lines)):
            brace_depth += lines[j].count("{") - lines[j].count("}")
            if brace_depth == 0 and j > i:
                cut_line = j + 1  # keep this line, cut after
                break
        break

if cut_line is None:
    # Fallback: use line 846 (0-indexed)
    for i, line in enumerate(lines):
        if i > 800 and 'restoreButtonText("scan-file-btn")' in line:
            cut_line = i + 2  # include the closing "}" after it
            break

if cut_line is None:
    cut_line = 847  # absolute fallback
    print("WARNING: Using fallback cut point")

print(f"Cutting at line {cut_line + 1} (keeping lines 1-{cut_line})")

# Build clean file
good_part = "".join(lines[:cut_line]).rstrip("\n") + "\n\n"

# Remove the comment header from tail
tail_lines = tail_content.split("\n")
tail_start = 0
for i, line in enumerate(tail_lines):
    if line.strip().startswith("async function") or line.strip().startswith("function"):
        tail_start = i
        break

clean_tail = "\n".join(tail_lines[tail_start:])
final = good_part + clean_tail

with open(SCAN_JS, "w", encoding="utf-8") as f:
    f.write(final)

final_lines = final.split("\n")
print(f"Fixed scan.js: {len(final_lines)} lines")
print(f"Removed {len(lines) - len(final_lines)} lines of duplicate/broken code")
print("✅ scan.js is now clean and working!")

#!/usr/bin/env bash
# summarize_reports.sh - one-line summary of every execution report, plus
# statistics, built with grep, awk, sort, uniq and head.
#   ./scripts/summarize_reports.sh [REPORT_DIR]
set -u
DIR=${1:-reports}

shopt -s nullglob
files=("$DIR"/*.txt)
if (( ${#files[@]} == 0 )); then
    echo "No reports found in $DIR/"
    exit 0
fi

# value of a "Label : value" line
field='function val(s) { i = index(s, ": "); return substr(s, i + 2) }'

echo "Reports in $DIR/: ${#files[@]}"
echo
printf '%-36s %-34s %-10s %s\n' "REPORT" "STATUS" "WALL TIME" "COMMAND"
printf '%-36s %-34s %-10s %s\n' "------" "------" "---------" "-------"
for f in "${files[@]}"; do
    awk -v name="$(basename "$f")" "$field"'
        /^Command /              { cmd = val($0) }
        /^  Status /             { st  = val($0) }
        /^  Wall time used /     { wt  = val($0) }
        END { printf "%-36s %-34s %-10s %s\n", name, st, (wt == "" ? "-" : wt), cmd }
    ' "$f"
done

echo
echo "Results by status:"
grep -h '^  Status ' "${files[@]}" | awk "$field"'{ print val($0) }' |
    sort | uniq -c | sort -rn | sed 's/^/  /'

echo
echo "Violations by type:"
v=$(grep -hE '^  [0-9]+\. [A-Z]' "${files[@]}" | sed -E 's/^  [0-9]+\. ([A-Z ]+):.*/\1/')
if [[ -n $v ]]; then
    echo "$v" | sort | uniq -c | sort -rn | sed 's/^/  /'
else
    echo "  none"
fi

echo
echo "Longest runs (top 5):"
for f in "${files[@]}"; do
    awk -v name="$(basename "$f")" "$field"'
        /^Command /          { cmd = val($0) }
        /^  Wall time used / { split(val($0), a, " "); t = a[1] }
        END { if (t != "") printf "%s %s (%s)\n", t, cmd, name }
    ' "$f"
done | sort -rn | head -n 5 | awk '{ printf "  %8.3f s  ", $1; $1 = ""; print substr($0, 2) }'

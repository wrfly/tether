package tools

import (
	"fmt"
	"strings"
)

type diffOpKind byte

const (
	diffEqual  diffOpKind = ' '
	diffDelete diffOpKind = '-'
	diffInsert diffOpKind = '+'
)

type diffOp struct {
	kind diffOpKind
	line string
}

// unifiedDiff produces a standard unified diff with the given number of context lines.
func unifiedDiff(relPath, oldText, newText string, contextLines int) string {
	if oldText == newText {
		return ""
	}
	oldLines := splitTextLines(oldText)
	newLines := splitTextLines(newText)

	// Trim common prefix and suffix to keep DP matrix tiny on large files with localized edits.
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	oldEnd := len(oldLines)
	newEnd := len(newLines)
	for oldEnd > prefix && newEnd > prefix && oldLines[oldEnd-1] == newLines[newEnd-1] {
		oldEnd--
		newEnd--
	}

	midOld := oldLines[prefix:oldEnd]
	midNew := newLines[prefix:newEnd]

	var ops []diffOp
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{kind: diffEqual, line: oldLines[i]})
	}

	// For very large changed spans, fall back to a simple delete+insert hunk to avoid O(M*N) memory.
	if len(midOld)*len(midNew) <= 2_000_000 {
		ops = append(ops, lcsDiff(midOld, midNew)...)
	} else {
		for _, l := range midOld {
			ops = append(ops, diffOp{kind: diffDelete, line: l})
		}
		for _, l := range midNew {
			ops = append(ops, diffOp{kind: diffInsert, line: l})
		}
	}

	for i := oldEnd; i < len(oldLines); i++ {
		ops = append(ops, diffOp{kind: diffEqual, line: oldLines[i]})
	}

	return formatUnifiedHunks(relPath, ops, contextLines)
}

func lcsDiff(a, b []string) []diffOp {
	m, n := len(a), len(b)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	ops := make([]diffOp, 0, m+n)
	i, j := 0, 0
	for i < m && j < n {
		if a[i] == b[j] {
			ops = append(ops, diffOp{kind: diffEqual, line: a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, diffOp{kind: diffDelete, line: a[i]})
			i++
		} else {
			ops = append(ops, diffOp{kind: diffInsert, line: b[j]})
			j++
		}
	}
	for ; i < m; i++ {
		ops = append(ops, diffOp{kind: diffDelete, line: a[i]})
	}
	for ; j < n; j++ {
		ops = append(ops, diffOp{kind: diffInsert, line: b[j]})
	}
	return ops
}

func formatUnifiedHunks(relPath string, ops []diffOp, ctx int) string {
	type opRange struct{ start, end int }
	var hunks []opRange

	for i, op := range ops {
		if op.kind == diffEqual {
			continue
		}
		start := i - ctx
		if start < 0 {
			start = 0
		}
		end := i + ctx + 1
		if end > len(ops) {
			end = len(ops)
		}
		if len(hunks) > 0 && start <= hunks[len(hunks)-1].end {
			if end > hunks[len(hunks)-1].end {
				hunks[len(hunks)-1].end = end
			}
		} else {
			hunks = append(hunks, opRange{start: start, end: end})
		}
	}
	if len(hunks) == 0 {
		return ""
	}

	// Precompute 1-based line numbers before each op.
	oldPos := make([]int, len(ops)+1)
	newPos := make([]int, len(ops)+1)
	oLine, nLine := 1, 1
	for i, op := range ops {
		oldPos[i] = oLine
		newPos[i] = nLine
		switch op.kind {
		case diffEqual:
			oLine++
			nLine++
		case diffDelete:
			oLine++
		case diffInsert:
			nLine++
		}
	}
	oldPos[len(ops)] = oLine
	newPos[len(ops)] = nLine

	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s", relPath, relPath)

	for _, h := range hunks {
		oStart := oldPos[h.start]
		nStart := newPos[h.start]
		oCount := oldPos[h.end] - oStart
		nCount := newPos[h.end] - nStart
		if oCount == 0 && oStart > 0 {
			oStart--
		}
		if nCount == 0 && nStart > 0 {
			nStart--
		}
		fmt.Fprintf(&b, "\n@@ -%d,%d +%d,%d @@", oStart, oCount, nStart, nCount)
		for i := h.start; i < h.end; i++ {
			b.WriteByte('\n')
			b.WriteByte(byte(ops[i].kind))
			b.WriteString(ops[i].line)
		}
	}
	return b.String()
}

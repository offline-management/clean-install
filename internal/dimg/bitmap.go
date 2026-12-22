package dimg

// AllocatedRuns returns the [start, end) runs of set bits among the first
// total bits of an allocation bitmap (LSB-first within each byte, as in the
// NTFS volume bitmap). Runs separated by at most mergeGap clear bits are
// merged into one.
func AllocatedRuns(bm []byte, total, mergeGap int64) [][2]int64 {
	var runs [][2]int64
	var i int64
	for i < total {
		for i < total {
			b := bm[i>>3]
			if b == 0 && i&7 == 0 {
				i += 8
				continue
			}
			if b>>(i&7)&1 == 1 {
				break
			}
			i++
		}
		if i >= total {
			break
		}
		s := i
		for i < total {
			b := bm[i>>3]
			if b == 0xFF && i&7 == 0 {
				i += 8
				continue
			}
			if b>>(i&7)&1 == 0 {
				break
			}
			i++
		}
		i = min(i, total)
		if n := len(runs); n > 0 && s-runs[n-1][1] <= mergeGap {
			runs[n-1][1] = i
		} else {
			runs = append(runs, [2]int64{s, i})
		}
	}
	return runs
}

// SplitRuns cuts the ranges in cut out of runs. Both are [start, end)
// lists sorted by start; cut ranges may overlap each other. It returns the
// remaining pieces of runs and the pieces that were cut (only the parts
// inside runs), each sorted.
func SplitRuns(runs, cut [][2]int64) (keep, removed [][2]int64) {
	j := 0
	for _, r := range runs {
		pos := r[0]
		for j < len(cut) && cut[j][1] <= pos {
			j++
		}
		for k := j; k < len(cut) && cut[k][0] < r[1]; k++ {
			s, e := max(cut[k][0], pos), min(cut[k][1], r[1])
			if e <= s {
				continue
			}
			if s > pos {
				keep = append(keep, [2]int64{pos, s})
			}
			if n := len(removed); n > 0 && removed[n-1][1] >= s {
				removed[n-1][1] = max(removed[n-1][1], e)
			} else {
				removed = append(removed, [2]int64{s, e})
			}
			pos = max(pos, e)
		}
		if pos < r[1] {
			keep = append(keep, [2]int64{pos, r[1]})
		}
	}
	return keep, removed
}

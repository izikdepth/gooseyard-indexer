package score

import (
	"context"
	"math"
	"sort"
	"strings"
	"time"

	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

// ComputePackageScore scores a single package on a 0-100 scale across 6 reliability dimensions.
func ComputePackageScore(r store.PackageScoringRow) model.ScoreBreakdown {
	var b model.ScoreBreakdown

	// 1. Test Coverage & Executability (0..25)
	if r.HasTests {
		b.Tests += 10
		if r.ExportedFuncs > 0 {
			ratio := float64(r.TestedSymbols) / float64(r.ExportedFuncs)
			if ratio > 1 {
				ratio = 1
			}
			b.Tests += 15 * ratio
		} else if r.TestedSymbols > 0 {
			b.Tests += 10
		}
	}

	// 2. Documentation & Clarity (0..15)
	if strings.TrimSpace(r.Doc) != "" {
		b.Docs += 6
	}
	if r.ExportedFuncs > 0 {
		docRatio := float64(r.DocumentedExp) / float64(r.ExportedFuncs)
		b.Docs += 9 * docRatio
	}

	// 3. Security Hygiene (0..20)
	switch r.SecurityModel {
	case "ownable_acl", "authz_acl", "previous_realm_acl":
		b.Security += 15
	case "mixed_acl":
		b.Security += 12
	case "stateless_library":
		b.Security += 14
	case "origin_caller_acl":
		b.Security += 6
	case "public_no_auth":
		if r.CrossingFuncs == 0 {
			b.Security += 12
		} else {
			b.Security += 4
		}
	}
	if r.HasAssertOrig {
		b.Security += 2.5
	}
	if r.HasPanicGuards {
		b.Security += 2.5
	}
	if r.HighSecFindings > 0 {
		b.Security -= float64(r.HighSecFindings) * 4.0
		if b.Security < 0 {
			b.Security = 0
		}
	}
	if b.Security > 20 {
		b.Security = 20
	}

	// 4. Modern Gno Compatibility (0..10)
	switch r.Era {
	case model.EraModernInterrealm, model.EraPureLibrary:
		b.Modernity = 10
	case model.EraLegacyStd:
		b.Modernity = 3
	}

	// 5. Ecosystem Adoption: reverse imports (p/) + live MsgCall traffic (r/) (0..20)
	importAdopt := 0.0
	if r.UsedByCount > 0 {
		importAdopt = 6.0 * math.Log2(1+float64(r.UsedByCount))
	}
	callAdopt := 0.0
	if r.MsgCallCount > 0 {
		callAdopt = 3.0*math.Log2(1+float64(r.MsgCallCount)) + 2.0*math.Log2(1+float64(r.UniqueCallers))
	}
	b.Adoption = math.Min(20, importAdopt+callAdopt)

	// 6. Code Substance & Completeness (0..10)
	if r.ExportedFuncs >= 2 {
		b.Substance += 4
	}
	if r.TypesCount > 0 {
		b.Substance += 3
	}
	if r.ValuesCount > 0 {
		b.Substance += 3
	}
	if r.StubOrProbe {
		b.Substance = math.Max(0, b.Substance-8)
	}

	total := b.Tests + b.Docs + b.Security + b.Modernity + b.Adoption + b.Substance
	if r.StubOrProbe {
		total = math.Min(total, 42)
	}
	if total < 0 {
		total = 0
	}
	if total > 100 {
		total = 100
	}
	b.Tests = round2(b.Tests)
	b.Docs = round2(b.Docs)
	b.Security = round2(b.Security)
	b.Modernity = round2(b.Modernity)
	b.Adoption = round2(b.Adoption)
	b.Substance = round2(b.Substance)
	b.Total = round2(total)
	return b
}

// RecomputeAll computes package reliability scores and Bayesian deployer reputation rankings,
// persists them into SQLite, and returns the sorted deployer leaderboard.
func RecomputeAll(ctx context.Context, st *store.Store) ([]model.DeployerProfile, error) {
	rows, err := st.LoadPackageScoringRows(ctx)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}

	pkgScores := make(map[string]float64, len(rows))
	type depAccum struct {
		namespaces map[string]struct{}
		pkgs       []store.PackageScoringRow
		realms     int
		libs       int
		tested     int
		dependents int
		msgCalls   int
		scoreSum   float64
	}
	byDeployer := make(map[string]*depAccum)

	for _, r := range rows {
		bd := ComputePackageScore(r)
		pkgScores[r.PkgPath] = bd.Total

		dep := r.Deployer
		if dep == "" {
			dep = "unknown"
		}
		acc, ok := byDeployer[dep]
		if !ok {
			acc = &depAccum{namespaces: make(map[string]struct{})}
			byDeployer[dep] = acc
		}
		if r.Namespace != "" {
			acc.namespaces[r.Namespace] = struct{}{}
		}
		acc.pkgs = append(acc.pkgs, r)
		if r.Kind == model.KindRealm {
			acc.realms++
		} else {
			acc.libs++
		}
		if r.HasTests {
			acc.tested++
		}
		acc.dependents += r.UsedByCount
		acc.msgCalls += r.MsgCallCount
		acc.scoreSum += bd.Total
	}

	const (
		priorWeight   = 3.0
		priorBaseline = 45.0
	)
	now := time.Now().UTC()
	deployers := make([]model.DeployerProfile, 0, len(byDeployer))

	for dep, acc := range byDeployer {
		n := len(acc.pkgs)
		avg := acc.scoreSum / float64(n)

		// Bayesian shrinkage prevents 1-off lucky contracts from beating proven ecosystem builders.
		bayesian := (float64(n)*avg + priorWeight*priorBaseline) / (float64(n) + priorWeight)
		adoptionBonus := math.Min(18.0, 3.5*math.Log2(1+float64(acc.dependents)+float64(acc.msgCalls)*0.1))
		testBonus := 0.0
		if n > 0 && float64(acc.tested)/float64(n) >= 0.5 {
			testBonus = 4.0
		}
		rep := bayesian + adoptionBonus + testBonus
		if rep > 100 {
			rep = 100
		}

		sort.Slice(acc.pkgs, func(i, j int) bool {
			si, sj := pkgScores[acc.pkgs[i].PkgPath], pkgScores[acc.pkgs[j].PkgPath]
			if si == sj {
				return acc.pkgs[i].PkgPath < acc.pkgs[j].PkgPath
			}
			return si > sj
		})
		topLimit := min(len(acc.pkgs), 5)
		topPkgs := make([]string, 0, topLimit)
		for i := 0; i < topLimit; i++ {
			topPkgs = append(topPkgs, acc.pkgs[i].PkgPath)
		}

		nss := make([]string, 0, len(acc.namespaces))
		for ns := range acc.namespaces {
			nss = append(nss, ns)
		}
		sort.Strings(nss)

		deployers = append(deployers, model.DeployerProfile{
			Deployer:        dep,
			Namespaces:      nss,
			Tier:            tierFromScore(rep),
			ReputationScore: round2(rep),
			PackageCount:    n,
			RealmCount:      acc.realms,
			LibraryCount:    acc.libs,
			TestedPackages:  acc.tested,
			TotalDependents: acc.dependents,
			TotalMsgCalls:   acc.msgCalls,
			AvgPackageScore: round2(avg),
			TopPackages:     topPkgs,
			UpdatedAt:       now,
		})
	}

	sort.Slice(deployers, func(i, j int) bool {
		if deployers[i].ReputationScore == deployers[j].ReputationScore {
			if deployers[i].TotalDependents == deployers[j].TotalDependents {
				return deployers[i].Deployer < deployers[j].Deployer
			}
			return deployers[i].TotalDependents > deployers[j].TotalDependents
		}
		return deployers[i].ReputationScore > deployers[j].ReputationScore
	})

	depByID := make(map[string]model.DeployerProfile, len(deployers))
	for i := range deployers {
		deployers[i].PriorityRank = i + 1
		depByID[deployers[i].Deployer] = deployers[i]
	}

	updates := make([]store.PackageScoreUpdate, 0, len(rows))
	for _, r := range rows {
		dep := r.Deployer
		if dep == "" {
			dep = "unknown"
		}
		dp := depByID[dep]
		updates = append(updates, store.PackageScoreUpdate{
			PkgPath:       r.PkgPath,
			PackageScore:  pkgScores[r.PkgPath],
			DeployerScore: dp.ReputationScore,
			DeployerTier:  dp.Tier,
		})
	}

	if err := st.ApplyScores(ctx, updates, deployers); err != nil {
		return nil, err
	}
	return deployers, nil
}

// PrioritizePaths orders candidate package paths so highest-reputation deployers/namespaces are checked first.
func PrioritizePaths(paths []string, priorityMap map[string]float64) []string {
	if len(paths) <= 1 || len(priorityMap) == 0 {
		return paths
	}
	out := make([]string, len(paths))
	copy(out, paths)
	sort.SliceStable(out, func(i, j int) bool {
		pi := pathPriority(out[i], priorityMap)
		pj := pathPriority(out[j], priorityMap)
		if pi == pj {
			return out[i] < out[j]
		}
		return pi > pj
	})
	return out
}

func pathPriority(pkgPath string, priorityMap map[string]float64) float64 {
	for _, prefix := range []string{"gno.land/r/", "gno.land/p/"} {
		if strings.HasPrefix(pkgPath, prefix) {
			rest := strings.TrimPrefix(pkgPath, prefix)
			ns, _, _ := strings.Cut(rest, "/")
			if score, ok := priorityMap[ns]; ok {
				return score
			}
			if score, ok := priorityMap["ns:"+ns]; ok {
				return score
			}
		}
	}
	return 0
}

func tierFromScore(score float64) string {
	switch {
	case score >= 75:
		return "S"
	case score >= 62:
		return "A"
	case score >= 50:
		return "B"
	case score >= 38:
		return "C"
	default:
		return "D"
	}
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}

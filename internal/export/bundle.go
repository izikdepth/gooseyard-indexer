package export

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

// FormatBundleMarkdown renders a ContextBundle into an AI-ready, hallucination-resistant Markdown blueprint.
func FormatBundleMarkdown(b *model.ContextBundle) string {
	var sb strings.Builder
	p := b.Package

	fmt.Fprintf(&sb, "# %s\n\n", p.PkgPath)
	fmt.Fprintf(&sb, "- **Kind**: `%s`\n", p.Kind)
	domainStr := "`" + p.Domain + "`"
	if p.SubDomain != "" {
		domainStr += " / `" + p.SubDomain + "`"
	}
	fmt.Fprintf(&sb, "- **Domain**: %s (confidence %.2f)\n", domainStr, p.DomainConfidence)
	fmt.Fprintf(&sb, "- **Gno Era**: `%s`\n", p.Era)
	if p.Deployer != "" {
		fmt.Fprintf(&sb, "- **Deployer**: `%s` (Tier `%s`, reputation %.2f, package score %.2f)\n",
			p.Deployer, p.DeployerTier, p.DeployerScore, p.PackageScore)
	}
	if p.MsgCallCount > 0 {
		fmt.Fprintf(&sb, "- **On-Chain Traffic**: %d `MsgCall` executions across %d unique callers\n",
			p.MsgCallCount, p.UniqueCallers)
	}
	if b.DeployerProfile != nil {
		fmt.Fprintf(&sb, "- **Deployer Track Record**: rank #%d, %d packages (%d tested, %d total dependents)\n",
			b.DeployerProfile.PriorityRank, b.DeployerProfile.PackageCount, b.DeployerProfile.TestedPackages, b.DeployerProfile.TotalDependents)
	}
	if p.SecurityModel != "" {
		fmt.Fprintf(&sb, "- **Security Model**: `%s`\n", p.SecurityModel)
	}
	if len(p.Standards) > 0 {
		fmt.Fprintf(&sb, "- **Implemented Standards**: %s\n", strings.Join(p.Standards, ", "))
	}
	if len(p.Capabilities) > 0 {
		fmt.Fprintf(&sb, "- **Capabilities**: %s\n", strings.Join(p.Capabilities, ", "))
	}
	if len(p.Evidence) > 0 {
		fmt.Fprintf(&sb, "- **Classification Evidence**: %s\n", strings.Join(p.Evidence, "; "))
	}
	if len(b.UsedBy) > 0 {
		fmt.Fprintf(&sb, "- **Imported By**: %s\n", strings.Join(b.UsedBy, ", "))
	}
	sb.WriteString("\n")

	if len(p.SecurityFindings) > 0 {
		sb.WriteString("## Security & Footgun Warnings\n\n")
		for _, f := range p.SecurityFindings {
			fmt.Fprintf(&sb, "- **[%s] `%s`** in `%s` (`%s:%d`): %s\n",
				strings.ToUpper(f.Severity), f.Rule, f.Function, f.File, f.Line, f.Message)
		}
		sb.WriteString("\n")
	}

	if b.VersionLineage != nil {
		vl := b.VersionLineage
		sb.WriteString("## Version Lineage & API Diff\n\n")
		fmt.Fprintf(&sb, "- **Canonical Version**: `%s`\n", vl.Canonical)
		fmt.Fprintf(&sb, "- **All Indexed Versions**: %s\n", strings.Join(vl.AllVersions, ", "))
		if vl.ComparedTo != "" {
			fmt.Fprintf(&sb, "- **Compared To**: `%s` (+%d added, -%d removed)\n", vl.ComparedTo, len(vl.Added), len(vl.Removed))
			for _, a := range vl.Added {
				fmt.Fprintf(&sb, "  - `+ %s`\n", a)
			}
			for _, r := range vl.Removed {
				fmt.Fprintf(&sb, "  - `- %s`\n", r)
			}
		}
		sb.WriteString("\n")
	}

	if p.Doc != "" {
		sb.WriteString("## Overview\n\n")
		sb.WriteString(p.Doc)
		sb.WriteString("\n\n")
	}

	if p.GnoMod != "" {
		sb.WriteString("## gnomod.toml\n\n```toml\n")
		sb.WriteString(strings.TrimSpace(p.GnoMod))
		sb.WriteString("\n```\n\n")
	}

	if len(p.Imports) > 0 {
		sb.WriteString("## Imports\n\n")
		for _, imp := range p.Imports {
			fmt.Fprintf(&sb, "- `%s`\n", imp)
		}
		sb.WriteString("\n")
	}

	if len(p.Values) > 0 {
		sb.WriteString("## State Schema & Constants\n\n```go\n")
		for _, v := range p.Values {
			if v.Doc != "" {
				fmt.Fprintf(&sb, "// %s\n", strings.ReplaceAll(v.Doc, "\n", "\n// "))
			}
			kw := "var"
			if v.IsConst {
				kw = "const"
			}
			line := fmt.Sprintf("%s %s", kw, v.Name)
			if v.Type != "" {
				line += " " + v.Type
			}
			if v.Value != "" {
				line += " = " + v.Value
			}
			sb.WriteString(line + "\n")
		}
		sb.WriteString("```\n\n")
	}

	if len(p.Types) > 0 {
		sb.WriteString("## Types\n\n```go\n")
		for _, t := range p.Types {
			if t.Doc != "" {
				fmt.Fprintf(&sb, "// %s\n", strings.ReplaceAll(t.Doc, "\n", "\n// "))
			}
			sb.WriteString(t.Decl)
			sb.WriteString("\n\n")
		}
		sb.WriteString("```\n\n")
	}

	if len(p.Functions) > 0 {
		sb.WriteString("## Functions & Methods (Grouped by Role)\n\n")
		byRole := map[string][]model.FunctionDef{}
		for _, fn := range p.Functions {
			byRole[fn.PrimaryRole] = append(byRole[fn.PrimaryRole], fn)
		}
		roles := make([]string, 0, len(byRole))
		for r := range byRole {
			roles = append(roles, r)
		}
		sort.Strings(roles)

		for _, role := range roles {
			fmt.Fprintf(&sb, "### Role: `%s`\n\n", role)
			for _, fn := range byRole[role] {
				fmt.Fprintf(&sb, "#### `%s` (`%s`, `%s:%d`, confidence %.2f)\n\n",
					fn.Signature, fn.CallingConvention, fn.File, fn.Line, fn.RoleConfidence)
				if fn.Doc != "" {
					fmt.Fprintf(&sb, "%s\n\n", fn.Doc)
				}
				if len(fn.Signals.Capabilities) > 0 {
					fmt.Fprintf(&sb, "- **Capabilities**: %s\n", strings.Join(fn.Signals.Capabilities, ", "))
				}
				if len(fn.Signals.PanicMessages) > 0 {
					fmt.Fprintf(&sb, "- **Panic / Guard Invariants**: `%s`\n", strings.Join(fn.Signals.PanicMessages, "`, `"))
				}
				if len(fn.Signals.EmittedEvents) > 0 {
					fmt.Fprintf(&sb, "- **Emitted Events**: `%s`\n", strings.Join(fn.Signals.EmittedEvents, "`, `"))
				}
				if len(fn.Evidence) > 0 {
					fmt.Fprintf(&sb, "- **Signals/Evidence**: %s\n", strings.Join(fn.Evidence, "; "))
				}
				if len(fn.Callers) > 0 {
					fmt.Fprintf(&sb, "- **Called By**: %s\n", strings.Join(fn.Callers, ", "))
				}
				if len(fn.Signals.ExternalCalls) > 0 {
					fmt.Fprintf(&sb, "- **External Calls**: %s\n", strings.Join(fn.Signals.ExternalCalls, ", "))
				}
				sb.WriteString("\n")
			}
		}
	}

	if len(b.Dependencies) > 0 {
		sb.WriteString("## Resolved On-Chain Dependency APIs\n\n")
		for _, dep := range b.Dependencies {
			fmt.Fprintf(&sb, "### `%s` (`%s`, era=`%s`)\n\n", dep.PkgPath, dep.Domain, dep.Era)
			if len(dep.Types) > 0 {
				sb.WriteString("Types: ")
				names := make([]string, 0, len(dep.Types))
				for _, t := range dep.Types {
					names = append(names, "`"+t.Name+"`")
				}
				sb.WriteString(strings.Join(names, ", "))
				sb.WriteString("\n\n")
			}
			if len(dep.Values) > 0 || len(dep.Functions) > 0 {
				sb.WriteString("```go\n")
				for _, v := range dep.Values {
					kw := "var"
					if v.IsConst {
						kw = "const"
					}
					fmt.Fprintf(&sb, "%s %s %s\n", kw, v.Name, v.Type)
				}
				for _, fn := range dep.Functions {
					fmt.Fprintf(&sb, "%s // role=%s, conv=%s\n", fn.Signature, fn.PrimaryRole, fn.CallingConvention)
				}
				sb.WriteString("```\n\n")
			}
		}
	}

	if len(b.CallerExamples) > 0 {
		sb.WriteString("## Real-World Caller Examples\n\n")
		for _, cc := range b.CallerExamples {
			fmt.Fprintf(&sb, "### `%s.%s` calling `%s` (`%s:%d`)\n\n```go\n%s\n```\n\n",
				cc.CallerPkg, cc.CallerFunc, cc.TargetSymbol, cc.File, cc.Line, cc.Snippet)
		}
	}

	if len(p.TestLinks) > 0 {
		sb.WriteString("## Linked Test / Filetest Examples\n\n")
		seenSnippets := map[string]struct{}{}
		count := 0
		for _, tl := range p.TestLinks {
			key := tl.TestFile + "#" + tl.TestFunc
			if _, ok := seenSnippets[key]; ok {
				continue
			}
			seenSnippets[key] = struct{}{}
			fmt.Fprintf(&sb, "### `%s` (`%s`, exercises `%s`)\n\n```go\n%s\n```\n\n", tl.TestFunc, tl.TestFile, tl.TargetSymbol, tl.Snippet)
			count++
			if count >= 6 {
				break
			}
		}
	}

	return sb.String()
}

// ExportAll writes sorted Markdown bundles by domain plus an index.json catalog to outDir.
func ExportAll(ctx context.Context, st *store.Store, outDir string) (int, error) {
	paths, err := st.ListAllPackagePaths(ctx)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return 0, err
	}

	type indexEntry struct {
		PkgPath       string       `json:"pkg_path"`
		Kind          string       `json:"kind"`
		Domain        string       `json:"domain"`
		SubDomain     string       `json:"sub_domain,omitempty"`
		Confidence    float64      `json:"domain_confidence"`
		Era           model.EraTag `json:"era"`
		Deployer      string       `json:"deployer,omitempty"`
		PackageScore  float64      `json:"package_score"`
		DeployerScore float64      `json:"deployer_score"`
		DeployerTier  string       `json:"deployer_tier,omitempty"`
		SecurityModel string       `json:"security_model,omitempty"`
		Standards     []string     `json:"standards,omitempty"`
		Summary       string       `json:"summary"`
		BundleFile    string       `json:"bundle_file"`
	}

	catalog := make([]indexEntry, 0, len(paths))
	for _, pkgPath := range paths {
		bundle, err := st.GetContractBundle(ctx, pkgPath, false)
		if err != nil {
			return 0, err
		}
		p := bundle.Package
		domainDir := filepath.Join(outDir, sanitizePathPart(p.Domain))
		if err := os.MkdirAll(domainDir, 0o755); err != nil {
			return 0, err
		}
		relFile := filepath.Join(sanitizePathPart(p.Domain), sanitizePathPart(p.PkgPath)+".md")
		if err := os.WriteFile(filepath.Join(outDir, relFile), []byte(FormatBundleMarkdown(bundle)), 0o644); err != nil {
			return 0, err
		}
		catalog = append(catalog, indexEntry{
			PkgPath:       p.PkgPath,
			Kind:          string(p.Kind),
			Domain:        p.Domain,
			SubDomain:     p.SubDomain,
			Confidence:    p.DomainConfidence,
			Era:           p.Era,
			Deployer:      p.Deployer,
			PackageScore:  p.PackageScore,
			DeployerScore: p.DeployerScore,
			DeployerTier:  p.DeployerTier,
			SecurityModel: p.SecurityModel,
			Standards:     p.Standards,
			Summary:       p.Summary,
			BundleFile:    relFile,
		})
	}

	indexBytes, err := json.MarshalIndent(catalog, "", "  ")
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(outDir, "index.json"), indexBytes, 0o644); err != nil {
		return 0, err
	}
	return len(paths), nil
}

func sanitizePathPart(s string) string {
	r := strings.NewReplacer("/", "__", ":", "_", " ", "_")
	return r.Replace(s)
}

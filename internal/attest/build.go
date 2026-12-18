package attest

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"

	"github.com/9uiLe/verlock/internal/adapters"
	"github.com/9uiLe/verlock/internal/canonjson"
	"github.com/9uiLe/verlock/internal/commitsha"
	"github.com/9uiLe/verlock/internal/dsse"
	"github.com/9uiLe/verlock/internal/keys"
	"github.com/9uiLe/verlock/internal/policy"
	"github.com/9uiLe/verlock/internal/reason"
)

var (
	shaRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	blobSHARe = regexp.MustCompile(`^[0-9a-f]{40}$|^[0-9a-f]{64}$`)
)

// Build constructs a statement and the artifact files it names. Commands
// and the policy digest come from the verified policy, not from the caller.
func Build(in SignInput) (Statement, map[string][]byte, error) {
	if !in.Policy.Issued() {
		return Statement{}, nil, reason.E(reason.PolicyInvalid, "policy was not verified")
	}
	if !commitsha.Valid(in.CommitSHA) || !commitsha.Valid(in.BaseSHA) {
		return Statement{}, nil, reason.E(reason.MetadataInvalid, "commitSHA and baseSHA must be 40 or 64 lowercase hex characters")
	}
	if in.StartedAt.IsZero() || in.FinishedAt.IsZero() || in.FinishedAt.Before(in.StartedAt) {
		return Statement{}, nil, reason.E(reason.MetadataInvalid, "run timestamps are invalid")
	}
	digest, err := in.Policy.Digest()
	if err != nil {
		return Statement{}, nil, err
	}
	if in.PolicyBlob != "" && !blobSHARe.MatchString(in.PolicyBlob) {
		return Statement{}, nil, reason.E(reason.MetadataInvalid, "policy blob SHA must be 40 or 64 lowercase hex characters")
	}
	if in.Attempts != nil {
		if err := in.Attempts.Validate(); err != nil {
			return Statement{}, nil, err
		}
	}
	files := map[string][]byte{}
	checks := make([]AttestCheck, 0, len(in.Observations))
	seen := map[string]struct{}{}
	var subjects []Subject
	for _, obs := range in.Observations {
		pol, ok := in.Policy.Check(obs.ID)
		if !ok {
			return Statement{}, nil, reason.Ef(reason.ExtraCheck, "unknown check %s", obs.ID)
		}
		if _, dup := seen[obs.ID]; dup {
			return Statement{}, nil, reason.Ef(reason.DuplicateCheck, "duplicate check %s", obs.ID)
		}
		seen[obs.ID] = struct{}{}
		if !adapters.ValidTermination(obs.Termination, obs.ExitCode) {
			return Statement{}, nil, reason.Ef(reason.MetadataInvalid, "check %s has an invalid termination", obs.ID)
		}
		if obs.StartedAt.IsZero() || obs.FinishedAt.Before(obs.StartedAt) ||
			obs.StartedAt.Before(in.StartedAt) || obs.FinishedAt.After(in.FinishedAt) {
			return Statement{}, nil, reason.Ef(reason.MetadataInvalid, "check %s timestamps fall outside the run", obs.ID)
		}
		arts, blobs, err := artifactsFor(pol, obs)
		if err != nil {
			return Statement{}, nil, err
		}
		for name, body := range blobs {
			files[name] = body
		}
		for _, art := range arts {
			subjects = append(subjects, Subject{Name: art.Name, Digest: Digest{SHA256: art.SHA256}})
		}
		code := obs.ExitCode
		checks = append(checks, AttestCheck{
			ID:            pol.QualifiedID,
			Adapter:       pol.Adapter,
			Command:       append([]string{}, pol.Command...),
			CommandString: pol.CommandString,
			ReportPath:    pol.Report,
			Termination:   obs.Termination,
			ExitCode:      &code,
			StartedAt:     FormatTime(obs.StartedAt),
			FinishedAt:    FormatTime(obs.FinishedAt),
			Artifacts:     arts,
		})
	}
	if checks == nil {
		checks = []AttestCheck{}
	}
	sort.Slice(subjects, func(i, j int) bool { return subjects[i].Name < subjects[j].Name })
	gitSub, err := gitCommitSubject(in.CommitSHA)
	if err != nil {
		return Statement{}, nil, err
	}
	subjects = append([]Subject{gitSub}, subjects...)
	finished := in.FinishedAt.UTC()
	st := Statement{
		Type:          StatementType,
		Subject:       subjects,
		PredicateType: PredicateType,
		Predicate: Predicate{
			Version: PredicateVer,
			Target:  Target{CommitSHA: in.CommitSHA, BaseSHA: in.BaseSHA},
			Policy:  PolicyRef{Digest: digest, BlobSHA: in.PolicyBlob},
			Timestamps: Timestamps{
				StartedAt:  FormatTime(in.StartedAt),
				FinishedAt: FormatTime(finished),
				ExpiresAt:  FormatTime(finished.Add(MaxValidity)),
			},
			Checks:   checks,
			Attempts: in.Attempts,
		},
	}
	return st, files, nil
}

func gitCommitSubject(sha string) (Subject, error) {
	alg, ok := commitsha.Algorithm(sha)
	if !ok {
		return Subject{}, reason.E(reason.MetadataInvalid, "commitSHA and baseSHA must be 40 or 64 lowercase hex characters")
	}
	d := Digest{}
	switch alg {
	case "sha1":
		d.SHA1 = sha
	case "sha256":
		d.SHA256 = sha
	default:
		return Subject{}, reason.E(reason.MetadataInvalid, "commitSHA and baseSHA must be 40 or 64 lowercase hex characters")
	}
	return Subject{Name: GitCommitName, Digest: d}, nil
}

func artifactsFor(pol policy.Check, obs Observation) ([]Artifact, map[string][]byte, error) {
	files := map[string][]byte{}
	var arts []Artifact
	add := func(role string, body []byte) error {
		if body == nil {
			return reason.Ef(reason.ArtifactMissing, "check %s is missing %s bytes", pol.QualifiedID, role)
		}
		if len(body) > MaxArtifactBytes {
			return reason.Ef(reason.ArtifactSize, "check %s %s exceeds 20MiB", pol.QualifiedID, role)
		}
		name := artifactName(pol.QualifiedID, role)
		sum := sha256.Sum256(body)
		arts = append(arts, Artifact{
			Name:   name,
			Role:   role,
			Size:   int64(len(body)),
			SHA256: hex.EncodeToString(sum[:]),
		})
		files[name] = append([]byte(nil), body...)
		return nil
	}
	switch pol.Adapter {
	case policy.AdapterJUnit, policy.AdapterRuff:
		if !obs.HasReport {
			return nil, nil, reason.Ef(reason.ArtifactMissing, "check %s requires a report", pol.QualifiedID)
		}
		if err := add("report", obs.Report); err != nil {
			return nil, nil, err
		}
	case policy.AdapterExit:
		if obs.HasReport {
			return nil, nil, reason.Ef(reason.ArtifactSet, "check %s does not take a report", pol.QualifiedID)
		}
	default:
		return nil, nil, reason.Ef(reason.AdapterMismatch, "unknown adapter %s", pol.Adapter)
	}
	if err := add("stdout", obs.Stdout); err != nil {
		return nil, nil, err
	}
	if err := add("stderr", obs.Stderr); err != nil {
		return nil, nil, err
	}
	return arts, files, nil
}

func artifactName(id, role string) string {
	return "checks/" + id + "/" + role
}

// SignStatement DSSE-signs the canonical JSON of st.
func SignStatement(st Statement, signer keys.Signer) (dsse.Envelope, []byte, error) {
	raw, err := canonjson.Marshal(st)
	if err != nil {
		return dsse.Envelope{}, nil, err
	}
	env, err := dsse.Sign(dsse.PayloadTypeInToto, raw, signer)
	if err != nil {
		return dsse.Envelope{}, nil, err
	}
	return env, raw, nil
}

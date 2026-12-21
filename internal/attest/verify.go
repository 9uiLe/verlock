package attest

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/9uiLe/verlock/internal/adapters"
	"github.com/9uiLe/verlock/internal/commitsha"
	"github.com/9uiLe/verlock/internal/dsse"
	"github.com/9uiLe/verlock/internal/jsonstrict"
	"github.com/9uiLe/verlock/internal/keys"
	"github.com/9uiLe/verlock/internal/policy"
	"github.com/9uiLe/verlock/internal/reason"
)

// Verify checks a bundle offline. It never contacts GitHub. The returned
// verdict is a closed sum: a pass, a pass that needs human review, an
// offline pass without a change list, or a failure. Human review does not
// by itself fail verification.
func Verify(opt Options) Verdict {
	return Classify(verifyReport(opt))
}

func verifyReport(opt Options) *Report {
	rep := newReport(opt.PolicyPath)
	c := &checker{rep: rep}
	now := opt.Now.UTC()
	if opt.Now.IsZero() {
		now = time.Now().UTC()
	}

	pol, digest, ok := c.loadPolicy(opt.PolicyPath)
	if !ok {
		return c.finish(false)
	}
	rep.PolicyDigest = digest

	trust, ok := c.loadTrust(opt.TrustPath)
	if !ok {
		return c.finish(false)
	}

	var required *policy.Resolution
	if opt.HasChanged {
		paths, err := policy.ParseChangedFiles(opt.Changed)
		if err != nil {
			c.add(asReason(err, reason.ChangedFiles))
		} else {
			res, err := pol.Resolve(paths)
			if err != nil {
				c.add(asReason(err, reason.PolicyInvalid))
				res = policy.Resolution{Checks: []policy.Check{}, Profiles: []string{}}
			}
			required = &res
			rep.Profiles = append([]string{}, res.Profiles...)
			matches, merr := pol.SensitiveMatches(paths)
			if merr != nil {
				c.add(asReason(merr, reason.PolicyInvalid))
				matches = nil
			}
			rep.HumanReview.Evaluated = true
			rep.HumanReview.Matches = matches
			rep.HumanReview.Required = len(matches) > 0
		}
	} else {
		rep.Notes = append(rep.Notes, "Changed files were not provided, so profile selection and sensitive-path review were not evaluated.")
	}

	envPath := filepath.Join(opt.BundleDir, "attestation.json")
	envBytes, err := readRegular(envPath, 2<<20)
	if err != nil {
		c.add(reason.R(reason.BundleUnreadable, "cannot read attestation.json ("+readKind(err)+")"))
		return c.finish(false)
	}
	sealed, err := VerifySignature(envBytes, trust, now)
	if err != nil {
		c.add(asReason(err, reason.SignatureInvalid))
		return c.finish(false)
	}
	if !sealed.Issued() {
		c.add(reason.R(reason.SignatureInvalid, "signature proof was not issued"))
		return c.finish(false)
	}
	rep.KeyID = sealed.Key().KeyID
	rep.Algorithm = sealed.Key().Algorithm
	if sealed.PayloadType() != dsse.PayloadTypeInToto {
		c.add(reason.R(reason.PayloadType, "payloadType must be application/vnd.in-toto+json"))
	}

	var st Statement
	if err := jsonstrict.Unmarshal(sealed.Payload(), &st); err != nil {
		var dup *jsonstrict.DuplicateKeyError
		if errors.As(err, &dup) {
			c.add(reason.R(reason.DuplicateJSONKey, dup.Error()))
		} else {
			c.add(reason.R(reason.StatementInvalid, "statement JSON is not a strict in-toto statement"))
		}
		return c.finish(true)
	}
	c.evaluate(opt, pol, sealed, digest, required, st, now)
	return c.finish(true)
}

type checker struct {
	rep *Report
}

func (c *checker) add(r reason.Reason) {
	if len(c.rep.Reasons) >= 80 {
		return
	}
	c.rep.Reasons = append(c.rep.Reasons, r)
}

func (c *checker) finish(sigOK bool) *Report {
	if c.rep.Reasons == nil {
		c.rep.Reasons = []reason.Reason{}
	}
	if c.rep.Notes == nil {
		c.rep.Notes = []string{}
	}
	if c.rep.Checks == nil {
		c.rep.Checks = []CheckResult{}
	}
	if c.rep.Profiles == nil {
		c.rep.Profiles = []string{}
	}
	if c.rep.HumanReview.Matches == nil {
		c.rep.HumanReview.Matches = []policy.SensitiveMatch{}
	}
	for i := range c.rep.Checks {
		if c.rep.Checks[i].Samples == nil {
			c.rep.Checks[i].Samples = []adapters.Sample{}
		}
		c.rep.Checks[i].OK = c.rep.Checks[i].OK && !c.hasCheckReason(c.rep.Checks[i].ID)
	}
	c.rep.OK = len(c.rep.Reasons) == 0
	switch {
	case !sigOK:
		c.rep.Notice = NoticeRejected
	case c.rep.OK:
		c.rep.Notice = NoticePass
	default:
		c.rep.Notice = NoticeContent
	}
	return c.rep
}

func (c *checker) hasCheckReason(id string) bool {
	for _, r := range c.rep.Reasons {
		if r.CheckID == id {
			return true
		}
	}
	return false
}

func (c *checker) loadPolicy(path string) (policy.VerifiedPolicy, string, bool) {
	b, err := readLimited(path, 1<<20)
	if err != nil {
		c.add(reason.R(reason.PolicyInvalid, "cannot read policy ("+readKind(err)+")"))
		return policy.VerifiedPolicy{}, "", false
	}
	pol, err := policy.Parse(b)
	if err != nil {
		c.add(asReason(err, reason.PolicyInvalid))
		return policy.VerifiedPolicy{}, "", false
	}
	digest, err := pol.Digest()
	if err != nil {
		c.add(reason.R(reason.PolicyInvalid, "cannot compute the policy digest"))
		return policy.VerifiedPolicy{}, "", false
	}
	return pol, digest, true
}

func (c *checker) loadTrust(path string) (*keys.TrustStore, bool) {
	b, err := readLimited(path, 1<<20)
	if err != nil {
		c.add(reason.R(reason.TrustInvalid, "cannot read trust file ("+readKind(err)+")"))
		return nil, false
	}
	trust, err := keys.ParseTrust(b)
	if err != nil {
		c.add(asReason(err, reason.TrustInvalid))
		return nil, false
	}
	return trust, true
}

func (c *checker) evaluate(opt Options, pol policy.VerifiedPolicy, sig VerifiedSignatureProof, digest string, required *policy.Resolution, st Statement, now time.Time) {
	if !pol.Issued() || !sig.Issued() {
		c.add(reason.R(reason.SignatureInvalid, "verification inputs were not proven"))
		return
	}
	if st.Type != StatementType {
		c.add(reason.R(reason.StatementType, "statement _type must be https://in-toto.io/Statement/v1"))
	}
	if st.PredicateType != PredicateType {
		c.add(reason.R(reason.PredicateType, "predicateType is not the Verlock verify/v1 predicate"))
	}
	if st.Predicate.Version != PredicateVer {
		c.add(reason.R(reason.MetadataInvalid, "predicate version must be 1"))
	}
	if st.Subject == nil || st.Predicate.Checks == nil {
		c.add(reason.R(reason.StatementInvalid, "subject and checks must be present"))
		return
	}
	if len(st.Predicate.Checks) > 256 || len(st.Subject) > 1024 {
		c.add(reason.R(reason.MetadataInvalid, "statement exceeds the check or subject limit"))
		return
	}
	c.rep.CommitSHA = st.Predicate.Target.CommitSHA
	c.rep.BaseSHA = st.Predicate.Target.BaseSHA
	if !commitsha.Valid(st.Predicate.Target.CommitSHA) {
		c.add(reason.R(reason.MetadataInvalid, "commitSHA must be 40 or 64 lowercase hex characters"))
	} else if opt.ExpectedCommit != "" && !same(opt.ExpectedCommit, st.Predicate.Target.CommitSHA) {
		c.add(reason.R(reason.CommitSHA, "commit SHA does not match the expected value"))
	}
	if opt.ExpectedCommit != "" && !commitsha.Valid(opt.ExpectedCommit) {
		c.add(reason.R(reason.CommitSHA, "expected commit SHA must be 40 or 64 lowercase hex characters"))
	}
	if !commitsha.Valid(st.Predicate.Target.BaseSHA) {
		c.add(reason.R(reason.MetadataInvalid, "baseSHA must be 40 or 64 lowercase hex characters"))
	} else if opt.ExpectedBase != "" && !same(opt.ExpectedBase, st.Predicate.Target.BaseSHA) {
		c.add(reason.R(reason.BaseSHA, "base SHA does not match the expected value"))
	}
	if opt.ExpectedBase != "" && !commitsha.Valid(opt.ExpectedBase) {
		c.add(reason.R(reason.BaseSHA, "expected base SHA must be 40 or 64 lowercase hex characters"))
	}
	if !same(st.Predicate.Policy.Digest, digest) {
		c.add(reason.R(reason.PolicyDigest, "policy digest does not match the signed predicate"))
	}
	if st.Predicate.Policy.BlobSHA != "" && !blobSHARe.MatchString(st.Predicate.Policy.BlobSHA) {
		c.add(reason.R(reason.MetadataInvalid, "policy blob SHA must be 40 or 64 lowercase hex characters"))
	} else {
		c.rep.PolicyBlobSHA = st.Predicate.Policy.BlobSHA
	}
	if st.Predicate.Attempts != nil {
		if err := st.Predicate.Attempts.Validate(); err != nil {
			c.add(asReason(err, reason.MetadataInvalid))
		} else {
			c.rep.Attempts = st.Predicate.Attempts
			if summary := st.Predicate.Attempts.Summary(); summary != "" {
				c.rep.Notes = append(c.rep.Notes, summary)
			}
		}
	}
	started, sOK := parseStamp(st.Predicate.Timestamps.StartedAt)
	finished, fOK := parseStamp(st.Predicate.Timestamps.FinishedAt)
	expires, eOK := parseStamp(st.Predicate.Timestamps.ExpiresAt)
	if !sOK || !fOK || !eOK || finished.Before(started) || !expires.After(finished) || expires.Sub(finished) > MaxValidity {
		c.add(reason.R(reason.MetadataInvalid, "bundle timestamps are missing, unordered, or expire more than 30 minutes after finishedAt"))
	} else {
		if !now.Before(expires) {
			c.add(reason.R(reason.Expired, "bundle expired at "+st.Predicate.Timestamps.ExpiresAt))
		}
		if started.After(now.Add(FutureSkew)) {
			c.add(reason.R(reason.MetadataInvalid, "startedAt is too far in the future"))
		}
		if finished.After(now.Add(FutureSkew)) {
			c.add(reason.R(reason.MetadataInvalid, "finishedAt is too far in the future"))
		}
	}

	artifactSubs := st.Subject
	if len(st.Subject) > 0 && st.Subject[0].Name == GitCommitName {
		c.checkGitCommitSubject(st.Subject[0], st.Predicate.Target.CommitSHA)
		artifactSubs = st.Subject[1:]
	}
	subjects := map[string]string{}
	for _, sub := range artifactSubs {
		if sub.Name == GitCommitName {
			c.add(reason.R(reason.ArtifactSet, "gitCommit subject must be subject[0]"))
			continue
		}
		if _, dup := subjects[sub.Name]; dup {
			c.add(reason.R(reason.ArtifactSet, "duplicate subject "+sub.Name))
			continue
		}
		if sub.Digest.SHA1 != "" || !shaRE.MatchString(sub.Digest.SHA256) {
			c.add(reason.R(reason.ArtifactDigest, "subject digest is not lowercase sha256 hex"))
			continue
		}
		subjects[sub.Name] = sub.Digest.SHA256
	}

	seenStmt := map[string]AttestCheck{}
	dup := map[string]bool{}
	for _, chk := range st.Predicate.Checks {
		if _, ok := seenStmt[chk.ID]; ok {
			dup[chk.ID] = true
			c.add(reason.RC(reason.DuplicateCheck, chk.ID, "check id appears more than once"))
			continue
		}
		seenStmt[chk.ID] = chk
	}

	requiredIDs := map[string]policy.Check{}
	var order []string
	if required != nil {
		for _, chk := range required.Checks {
			requiredIDs[chk.QualifiedID] = chk
			order = append(order, chk.QualifiedID)
		}
		for id := range requiredIDs {
			if _, ok := seenStmt[id]; !ok {
				c.add(reason.RC(reason.MissingCheck, id, "required check is missing from the bundle"))
				c.rep.Checks = append(c.rep.Checks, CheckResult{
					ID: id, Adapter: requiredIDs[id].Adapter, Detail: "missing from bundle",
				})
			}
		}
	}

	if required != nil {
		for _, id := range order {
			chk, ok := seenStmt[id]
			if !ok || dup[id] {
				continue
			}
			c.evalOne(opt.BundleDir, requiredIDs[id], chk, subjects, started, finished, sOK && fOK)
		}
	}
	for _, chk := range st.Predicate.Checks {
		if dup[chk.ID] {
			continue
		}
		if _, seen := requiredIDs[chk.ID]; seen && required != nil {
			continue
		}
		polCheck, inPolicy := pol.Check(chk.ID)
		if required != nil || !inPolicy {
			c.add(reason.RC(reason.ExtraCheck, chk.ID, "check is not in the required set"))
			c.rep.Checks = append(c.rep.Checks, CheckResult{
				ID: chk.ID, Adapter: chk.Adapter, Detail: "not required by the resolved policy",
			})
			continue
		}
		c.evalOne(opt.BundleDir, polCheck, chk, subjects, started, finished, sOK && fOK)
	}

	used := map[string]struct{}{}
	for _, chk := range st.Predicate.Checks {
		if dup[chk.ID] {
			continue
		}
		for _, art := range chk.Artifacts {
			used[art.Name] = struct{}{}
		}
	}
	if len(subjects) != len(used) {
		c.add(reason.R(reason.ArtifactSet, "subject set does not match the check artifacts"))
	}
}

func (c *checker) checkGitCommitSubject(sub Subject, commit string) {
	alg, ok := commitsha.Algorithm(commit)
	if !ok {
		c.add(reason.R(reason.MetadataInvalid, "gitCommit subject does not match commitSHA"))
		return
	}
	switch alg {
	case "sha1":
		if sub.Digest.SHA256 != "" || !same(sub.Digest.SHA1, commit) {
			c.add(reason.R(reason.MetadataInvalid, "gitCommit subject digest must be sha1 of the 40-character commit SHA"))
		}
	case "sha256":
		if sub.Digest.SHA1 != "" || !same(sub.Digest.SHA256, commit) {
			c.add(reason.R(reason.MetadataInvalid, "gitCommit subject digest must be sha256 of the 64-character commit SHA"))
		}
	default:
		c.add(reason.R(reason.MetadataInvalid, "gitCommit subject does not match commitSHA"))
	}
}

func (c *checker) evalOne(bundle string, pol policy.Check, chk AttestCheck, subjects map[string]string, runStart, runFinish time.Time, timesOK bool) {
	row := CheckResult{ID: pol.QualifiedID, Adapter: pol.Adapter, Detail: "not evaluated"}
	if chk.Adapter != pol.Adapter {
		c.add(reason.RC(reason.AdapterMismatch, pol.QualifiedID, "adapter does not match the policy"))
	}
	if !slices.Equal(chk.Command, pol.Command) || chk.CommandString != pol.CommandString {
		c.add(reason.RC(reason.CommandMismatch, pol.QualifiedID, "command does not match the policy"))
	}
	if chk.ReportPath != pol.Report {
		c.add(reason.RC(reason.ReportPath, pol.QualifiedID, "reportPath does not match the policy"))
	}
	if chk.ExitCode == nil || !adapters.ValidTermination(chk.Termination, *chk.ExitCode) {
		c.add(reason.RC(reason.MetadataInvalid, pol.QualifiedID, "termination and exit code are invalid"))
		row.Detail = "invalid termination metadata"
		c.rep.Checks = append(c.rep.Checks, row)
		return
	}
	cs, cOK := parseStamp(chk.StartedAt)
	cf, fOK := parseStamp(chk.FinishedAt)
	if !cOK || !fOK || cf.Before(cs) || (timesOK && (cs.Before(runStart) || cf.After(runFinish))) {
		c.add(reason.RC(reason.MetadataInvalid, pol.QualifiedID, "check timestamps are invalid"))
	}
	want := expectedArtifacts(pol)
	if !sameArtifacts(want, chk.Artifacts) {
		c.add(reason.RC(reason.ArtifactSet, pol.QualifiedID, "artifact list does not match the adapter"))
		row.Detail = "artifact list rejected"
		c.rep.Checks = append(c.rep.Checks, row)
		return
	}
	var report []byte
	intact := true
	for _, art := range chk.Artifacts {
		body, kind := c.readOne(bundle, pol.QualifiedID, art, subjects)
		if kind != "" {
			intact = false
			continue
		}
		if art.Role == "report" {
			report = body
		}
	}
	if !intact {
		row.Detail = "artifact integrity check failed"
		c.rep.Checks = append(c.rep.Checks, row)
		return
	}
	req := adapters.Request{
		CheckID:       pol.QualifiedID,
		Termination:   chk.Termination,
		ExitCode:      *chk.ExitCode,
		WantExit:      pol.Require.ExitCode,
		MinExecuted:   pol.Require.MinExecuted,
		MaxFailed:     pol.Require.MaxFailed,
		MaxErrors:     pol.Require.MaxErrors,
		MaxSkipped:    pol.Require.MaxSkipped,
		MaxViolations: pol.Require.MaxViolations,
		Report:        report,
	}
	var result adapters.Result
	switch pol.Adapter {
	case policy.AdapterJUnit:
		result = adapters.JUnit(req)
	case policy.AdapterRuff:
		result = adapters.Ruff(req)
	case policy.AdapterExit:
		result = adapters.ExitCode(req)
	default:
		c.add(reason.RC(reason.AdapterMismatch, pol.QualifiedID, "unsupported adapter"))
		row.Detail = "unsupported adapter"
		c.rep.Checks = append(c.rep.Checks, row)
		return
	}
	for _, r := range result.Reasons {
		c.add(r)
	}
	row.Detail = result.Detail
	row.Samples = result.Samples
	row.OK = len(result.Reasons) == 0
	c.rep.Checks = append(c.rep.Checks, row)
}

func (c *checker) readOne(bundle, id string, art Artifact, subjects map[string]string) ([]byte, string) {
	if !artifactNameRE.MatchString(art.Name) || art.Size < 0 || !shaRE.MatchString(art.SHA256) {
		c.add(reason.RC(reason.ArtifactSet, id, "artifact name, role, or digest is malformed"))
		return nil, "bad"
	}
	sub, ok := subjects[art.Name]
	if !ok || !same(sub, art.SHA256) {
		c.add(reason.RC(reason.ArtifactDigest, id, art.Name+" subject digest does not match the predicate"))
		return nil, "digest"
	}
	body, err := readRegular(filepath.Join(bundle, "artifacts", filepath.FromSlash(art.Name)), MaxArtifactBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			c.add(reason.RC(reason.ArtifactMissing, id, art.Name+" is missing"))
		} else if err.Error() == "too large" {
			c.add(reason.RC(reason.ArtifactSize, id, art.Name+" exceeds 20MiB"))
		} else {
			c.add(reason.RC(reason.ArtifactMissing, id, art.Name+" is not a regular file"))
		}
		return nil, "missing"
	}
	if int64(len(body)) != art.Size {
		c.add(reason.RC(reason.ArtifactSize, id, art.Name+" size does not match the predicate"))
		return nil, "size"
	}
	sum := sha256.Sum256(body)
	got := hex.EncodeToString(sum[:])
	if !same(got, art.SHA256) {
		c.add(reason.RC(reason.ArtifactDigest, id, art.Name+" sha256 does not match the file bytes"))
		return nil, "digest"
	}
	return body, ""
}

func expectedArtifacts(pol policy.Check) []Artifact {
	var roles []string
	switch pol.Adapter {
	case policy.AdapterJUnit, policy.AdapterRuff:
		roles = []string{"report", "stdout", "stderr"}
	default:
		roles = []string{"stdout", "stderr"}
	}
	out := make([]Artifact, 0, len(roles))
	for _, role := range roles {
		out = append(out, Artifact{Name: artifactName(pol.QualifiedID, role), Role: role})
	}
	return out
}

func sameArtifacts(want []Artifact, got []Artifact) bool {
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Role != want[i].Role {
			return false
		}
	}
	return true
}

func parseStamp(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	if t.Year() < 2000 || t.Year() > 2100 {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func same(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func asReason(err error, fallback string) reason.Reason {
	var coded *reason.Error
	if errors.As(err, &coded) {
		return reason.R(coded.Code, coded.Msg)
	}
	if err == nil {
		return reason.R(fallback, fallback)
	}
	return reason.R(fallback, err.Error())
}

func readKind(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "file not found"
	case err != nil && err.Error() == "too large":
		return "file exceeds the size limit"
	case err != nil && err.Error() == "not a regular file":
		return "not a regular file"
	default:
		return "cannot read file"
	}
}

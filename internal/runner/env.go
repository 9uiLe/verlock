package runner

import (
	"errors"
	"regexp"
	"strings"
)

var userRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// EnvSpec is the explicit environment of a check process.
// Values are copied one by one. The parent environment is not inherited.
type EnvSpec struct {
	Path         string
	Home         string
	RealHome     string
	GradleHome   string
	Tmp          string
	DeveloperDir string
	User         string
}

// Environment returns an env -i style list. GITHUB_TOKEN is not a field,
// so it cannot be passed through this function.
func Environment(spec EnvSpec) ([]string, error) {
	fields := []string{spec.Path, spec.Home, spec.RealHome, spec.GradleHome, spec.Tmp, spec.DeveloperDir, spec.User}
	for _, f := range fields {
		if strings.ContainsAny(f, "\n\r") || strings.ContainsRune(f, 0) {
			return nil, errors.New("environment value contains a control character")
		}
	}
	if spec.Path == "" {
		spec.Path = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
	}
	if spec.Home == "" || spec.RealHome == "" || spec.GradleHome == "" || spec.Tmp == "" {
		return nil, errors.New("workspace environment paths are incomplete")
	}
	env := []string{
		"PATH=" + spec.Path,
		"HOME=" + spec.Home,
		"CFFIXED_USER_HOME=" + spec.RealHome,
		"GRADLE_USER_HOME=" + spec.GradleHome,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"TMPDIR=" + spec.Tmp,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
	}
	if spec.DeveloperDir != "" {
		env = append(env, "DEVELOPER_DIR="+spec.DeveloperDir)
	}
	if spec.User != "" {
		if !userRE.MatchString(spec.User) {
			return nil, errors.New("user name is invalid")
		}
		env = append(env, "USER="+spec.User, "LOGNAME="+spec.User)
	}
	return env, nil
}

// CommandArgv returns the argv that will be executed. A seatbelt profile
// wraps the policy command with sandbox-exec. The policy command is never
// joined into a shell string.
func CommandArgv(policyCmd []string, seatbeltProfile string) ([]string, error) {
	if len(policyCmd) == 0 || len(policyCmd) > 32 {
		return nil, errors.New("policy command is empty")
	}
	for _, a := range policyCmd {
		if a == "" || strings.ContainsRune(a, 0) {
			return nil, errors.New("policy command contains an empty argument")
		}
	}
	if seatbeltProfile == "" {
		return append([]string{}, policyCmd...), nil
	}
	if strings.ContainsRune(seatbeltProfile, 0) {
		return nil, errors.New("seatbelt profile path is invalid")
	}
	out := make([]string, 0, len(policyCmd)+3)
	out = append(out, "sandbox-exec", "-f", seatbeltProfile)
	out = append(out, policyCmd...)
	return out, nil
}

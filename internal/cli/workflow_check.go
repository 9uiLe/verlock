package cli

import (
	"flag"
	"fmt"
	"io"

	"github.com/9uiLe/verlock/internal/wflint"
)

func cmdWorkflowCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("workflow-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, `verlock workflow-check — check workflow YAML for pins and injection

Looks at .github/workflows and examples/workflows under the directory
argument, or the current directory when the argument is omitted.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 1 {
		fs.Usage()
		return 2
	}
	root := "."
	if fs.NArg() == 1 {
		root = fs.Arg(0)
	}
	problems, err := wflint.CheckDir(root)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(stderr, p.String())
		}
		return 1
	}
	fmt.Fprintln(stdout, "verlock: workflow check ok")
	return 0
}

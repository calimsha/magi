---
status: accepted
---

# The scope reader walks a line once, and a rule applies to a position

Several checks need to understand the same command line: the scope check and the guards against deletes, bursts,
password guessing and the use of credentials. If each cut the line into words for itself, a hole closed in one would
stay open in the next.

## Decision

**One walk reads the line**, and every check asks its result. The walk gives the commands of the line, the arguments
of each as its tool reads them, what each is fed, what variables it sees and which hosts it contacts. Text that
another shell will run, such as the argument of `bash -c`, is walked the same way.

**A rule applies to a position.** Whether a word is a host, a file or mere text depends on where it stands: in which
command, as which argument. The row of that command says what the place holds (ADR-0050). In a command no row
describes, the shape of the word decides.

**A destination the line does not spell** still counts for the guards. A command whose tool expects a host there is
taken to contact something. The scope check cannot say what, and a tool without a file is not seen.

## Considered options

- A reader per check: the same rule in several places, and the same hole.
- A shell parser from a library: it says what bash runs. The check also reads typed lines, remote shells and
  PowerShell.
- Rules as conditions in code: a row can be listed and is tested by its own example lines.
- A name in no host position noted and never refused: this was taken in part, for lines bash runs (ADR-0040).

## Consequences

One mistake in the walk misleads every check. A change to it is therefore run against archived worker calls. The
verdicts must not change, or the ones that do go to the operator.

`docs/architecture/scope.md` tells what the walk gives.

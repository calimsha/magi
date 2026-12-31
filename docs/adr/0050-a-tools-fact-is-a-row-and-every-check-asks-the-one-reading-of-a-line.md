---
status: accepted
---

# A tool's fact is a row, and every check asks the one reading of a line

The scope check and the guards need two things: what each tool does with its words, and which commands a line runs.
The second is the walk of ADR-0028. The first is hundreds of small facts, such as that `-iL` of nmap names a file of
targets. Spread over tables and conditions, an option added for one check is missing in the next.

## Decision

**A tool is one YAML file**, in `src/magi/exec/extract/specs/`. It says how the tool reads its options, what each
option and argument holds, which class the tool is in, such as `deleter` or `burst`, and which hosts it reaches
without naming them (ADR-0057). The class `bulk` says that what a `deleter` deletes is more than its line names. It holds example lines with the reading each must give, and the tests run every one.
Options that many tools share, such as the parameters of every cmdlet, stand once in `common/`, and a row names the file.

**The vocabulary is closed.** A file that uses a word the vocabulary lacks does not load. The words are listed in
`specs/__init__.py`. A new one is a change to this decision, since every reader has to say what it makes of it. A new
file or a new option is not. A host inside a longer word (`host=db01 user=x`, `sql01\INST`) needs no word of its own: the
file holds a pattern that finds it.

Two words tell what a tool does with its standard input when it passes it on. `sent` is what another machine runs, the
commands of `ssh` or the statements of a database client, and is read for the hosts it names. `raw` is bytes for the host
the tool connects to, as with `nc`, and is what the line says to that host. One word relates two arguments of a tool:
`pins` names the option that gives a URL's host and port another address to connect to, as curl's `--resolve` does. One word
tells of the inside of a file: `described` names the keys of a YAML file, the block that only describes it first, as the
`info` of a nuclei template.

**A row tells what its tool does where it acts.** Four classes say it, outright or where the arguments meet a condition:
a `destroyer` removes or overwrites a store or a tree whole, a `stopper` halts or restarts a machine or a service, a
`flooder` is run for the load it makes, and a `changer` creates or changes an object. The condition `valued` asks the
value an option is given, such as `PUT` for curl's `-X`, and `opens` the words a command begins with, such as
`ec2 stop-instances` for `aws`, so that a name or an option's value that reads like an action is none. The statements a
client sends have rows as commands do: a row that names a `language` is found by the word a statement opens with, so `drop`
stands in a row of SQL. Where a command runs is no fact of its row. The walk keeps it for each command, with the command
that carried it there. A slot of the form `socket`, such as that of mysql's `-S`, says that the server is one of the machine
the client runs on, as a path in the place of a host does. An option or an argument marked as the `subject` holds the account
that the tool does it to, as `usermod -L bob` locks `bob`, and an example line says which accounts that gives.

**A row tells how its tool logs in** (ADR-0075). An option or an argument holds an account, a password, both, or the realm of
the accounts beside it, and says whether it names a list of them. Four classes say what the words alone do not: a tool with
`own-accounts` logs in with, or acts on, accounts that each host keeps itself, one with `in-pairs` tries the nth account with the
nth password alone, one with `own-guesses` tries what its line does not name, and one that is `uncounted` sends what its line
names more often than the line tells.

**A guard asks for classes, slots and contacts.** It keeps no table of tools and cuts no text into commands. For the
source of a program some guards have patterns of their own. The names of tools that the code still holds are listed in
a test and may not grow unnoticed.

**A tool without a file** is read by the shape of its words, so a full address is still found, and a dotted name under
a known ending or one the scope uses. It is in no class. In a run that only looks at its targets it may not contact
one.

## Considered options

- A table in code for each fact: one tool stands in many, and an option added to one is missing in the others.
- The rows as Python: a row could then be computed, and rules would creep back into code.
- The rows under `content/`: an edit would reach a live run without the replay, and a row decides what the check lets
  through.
- A parser from a library: it would not read many of the lines typed into a session, so a second reader would stay.
- A command without a file refused: many ordinary lines hold one.
- A parser per language to find loops in source: indentation tells enough for what the workers write.
- What a command does at a target told by each guard's own patterns: every carrier of a command, such as `ssh`,
  `mysql -e`, a here-document or a script, would have to be read again in each.

## Consequences

A wrong row misleads every check at once. Against that stand the example lines, a test that every tool a skill teaches
has a file or a stated reason to have none, and the replay of archived calls.

A guard that asks for a class does not see a tool without a file.

A test asks before a module of the engine grows by more than a tenth, so a mistake is settled by a row before it is settled by code.

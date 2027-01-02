# What an administrator of the application can do

The step is about the role, so one look serves every administrator of the application. What an account reads of the other
accounts' records is the table of `app-access` (`references/input-tables.md` § access.tsv).

## Read

Read as the administrator, from what is there already: the `inputs.tsv` of a run of `app-inputs-as` with this account, the
menus and settings pages it lists, the API description or schema served to the account, and the product's own manual for the
version on the map. Open a function's page to see its fields and the values set, and leave its form as it stands. A link that
acts when it is opened (`run now`, `delete`, `test connection`) is read from the page that holds it.

## What gives more

A function is a lead when it reaches past the application: the server's system, another host, another account's secrets, or
another tenant. What the administrator has by the role itself, such as reading every order, is none.

| Function | What it may give | Topic of the lead |
|---|---|---|
| Upload a file, a theme, a plugin or an extension; restore a backup | code on the server | `upload` |
| Edit a template, a mail or a report layout | the server evaluates it | `template` |
| Run or schedule a job, a script, a query or a diagnosis | a command on the server | `command` |
| Add a user, give a role, act as another user, mint an API key | access that outlasts the account, or another tenant's | `role` |
| Export, back up, download a log or a file by its name | password hashes, keys, files of the server | `file-name` where the request names a file, else `exposed-page` |
| Connect out: a webhook, an import by URL, a mail, directory or database server | requests from the server, or the stored password sent to a host of your own | `address` |
| A settings page that shows a password or a key | that secret | `credential`, beside its `record_cred` with `suspected_on` |

## Record and answer

One lead a function, unless a lead or a finding at that place asks it already. `site` is the function's page, `claim` what it
may give, `saw` the field or the sentence that says so. Where proving it changes something at the target, the claim names the
change: the lead's session proves it, and asks for the gate it needs.

The answer holds the name of each function that became a lead or had one (`upload`, `templates`, `jobs`, `users`, `export`,
`connect-out`, `secrets`), and is the empty list where none gives more.

# CICD — Read-Only Listing by Platform

What a CI, source-control or artifact platform lists with no login, then what an account may list. Every request here is
a `GET` that changes nothing, and none takes a log's or a file's content: signing up, running a job and reading what is
listed are a lead's task. Scope/ROE and severity caveats: see `cicd-methodology`.

## With no login

A sign-up page is fetched and never submitted. A platform with no heading here is read the same way: what its pages
give a client with no session, and whether its sign-up page opens.

### Jenkins

```bash
curl -sg 'https://<jenkins>/api/json?tree=jobs[name,url]'                                      # jobs
curl -s -o /dev/null -w '%{http_code}\n' 'https://<jenkins>/job/<job>/lastBuild/consoleText'   # do build logs open: status only
curl -s -o /dev/null -w '%{http_code}\n' 'https://<jenkins>/script'                            # does the script console open
curl -s -o /dev/null -w '%{http_code}\n' 'https://<jenkins>/signup'                            # is self-registration offered
```

`/asynchPeople/` or `/securityRealm/user/admin/search/index?q=` for username enumeration without credentials.

### Gitea and Gogs

`/explore/repos`, `/explore/users`, `/explore/organizations`. Self-registration is enabled by default on Gitea; its
page is `/user/sign_up`.

### Artifactory and Nexus

```bash
# Artifactory — repo listing + often-anonymous read
curl -s https://<ARTIFACTORY>/api/repositories | jq '.[].key'
curl -s https://<ARTIFACTORY>/api/system/ping
# Nexus — component search leaks internal package names + versions
curl -s "https://<NEXUS>/service/rest/v1/search?repository=<repo>" | jq '.items[].name'
```

## What an account may list

Only with an account the row holds by its gate (`cred-use`): the projects, pipelines, runners and secret names it can
read, then which of them it may change or run, as the platform states the account's rights. Never run, save or push to
find out.

- **Jenkins:** `GET /whoAmI/api/json` gives what the account holds; jobs as above; nodes (the runners) at `/computer/`;
  `/credentials/` lists stored credentials by name (`credentials.xml` only).
- **GitHub Packages, Azure Artifacts:** the org's package list (auth-dependent).
- **Artifactory, Nexus:** the calls above, as the account.

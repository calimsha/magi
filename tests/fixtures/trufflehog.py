"""trufflehog's JSON lines as the pod writes them: a result found in a repository, and one of `ext-js`'s `trufflehog
filesystem` over the responses katana stored."""
import json


def trufflehog_line(verified, detector, repo, file, line, raw, commit="eb417ded7c30434af4ddee8f5c41077ac8eaa257", git="",
                    host="github.com"):
    """A result found in `file` of repository `repo` (`<owner>/<repo>`) on `host`, `git` a suffix its URL carries."""
    return json.dumps({"SourceMetadata": {"Data": {"Github": {
        "link": f"https://{host}/{repo}/blob/{commit}/{file}#L{line}", "repository": f"https://{host}/{repo}{git}",
        "commit": commit, "file": file, "line": line, "email": "dev@acme.test"}}},
        "SourceID": 1, "SourceType": 7, "SourceName": "trufflehog - github", "DetectorType": 8, "DetectorName": detector,
        "Verified": verified, "Raw": raw, "RawV2": "", "Redacted": "", "ExtraData": {"version": "2"}})


def script_line(verified, detector, path, line, raw, **more):
    """A result found in the stored response at `path` (`.../responses/<host>[_<port>]/<sha>.txt`), with what the
    pipeline adds to it."""
    return json.dumps({"SourceMetadata": {"Data": {"Filesystem": {"file": path, "line": line}}}, "SourceID": 1,
                       "SourceType": 15, "SourceName": "trufflehog - filesystem", "DetectorType": 16,
                       "DetectorName": detector, "Verified": verified, "Raw": raw, "RawV2": "", "Redacted": "", **more})

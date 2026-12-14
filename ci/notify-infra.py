"""Propose the validated SDK revision in the downstream Gitea repository."""

import base64
import json
import os
import re
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def api(endpoint, path, *, method="GET", body=None, missing_ok=False):
    request = Request(
        endpoint + path,
        method=method,
        headers={
            "Authorization": "token " + os.environ["INFRA_GITEA_TOKEN"],
            "Content-Type": "application/json",
        },
        data=json.dumps(body).encode() if body is not None else None,
    )
    try:
        with build_opener(NoRedirect()).open(request, timeout=30) as reply:
            return json.loads(reply.read() or "null")
    except HTTPError as error:
        if missing_ok and error.code == 404:
            return None
        raise RuntimeError(f"Gitea returned {error.code} for {method} {path.split('?')[0]}") from None


def main():
    repository = urlsplit(os.environ["INFRA_GITEA_REPOSITORY"])
    if repository.scheme != "https" or not re.fullmatch(r"/[\w.-]+/[\w.-]+", repository.path):
        raise SystemExit("Expected the HTTPS URL of the downstream Infra repository")
    endpoint = f"https://{repository.netloc}/api/v1/repos"
    infra = repository.path
    sdk = "/" + os.environ["CI_REPO"]
    revision = os.environ["CI_COMMIT_SHA"]
    if not re.fullmatch(r"/[\w.-]+/[\w.-]+", sdk) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise SystemExit("Invalid SDK repository or commit")
    if api(endpoint, sdk + "/branches/master")["commit"]["id"] != revision:
        print("A newer SDK commit is already on master")
        return

    pin = infra + "/contents/ansible/vars/omada/sdk-requirements.txt"
    current = api(endpoint, pin + "?ref=main")
    old = base64.b64decode(current["content"]).decode()
    source = f"https://{repository.netloc}{sdk}.git"
    allowed_sources = (
        re.escape(source) + "|" + re.escape("https://github.com/titosemi/tplink-omada-api.git")
    )
    if not re.fullmatch(rf"tplink-omada-client @ git\+(?:{allowed_sources})@[a-f0-9]{{40}}\n", old):
        raise SystemExit("Unexpected downstream SDK requirement")
    content = f"tplink-omada-client @ git+{source}@{revision}\n"
    if old == content:
        print("Infra already pins this SDK revision")
        return

    branch = f"automation/omada-sdk-{revision}"
    title = f"Update Omada SDK to {revision[:12]}"
    previous = api(endpoint, pin + "?" + urlencode({"ref": branch}), missing_ok=True)
    if previous is None:
        api(endpoint, pin, method="PUT", body={
            "branch": "main", "new_branch": branch, "sha": current["sha"], "message": title,
            "content": base64.b64encode(content.encode()).decode(),
        })
    elif base64.b64decode(previous["content"]).decode() != content:
        raise SystemExit("The existing automation branch has a different SDK pin")

    pulls = api(endpoint, infra + "/pulls?" + urlencode({"head": branch, "base": "main", "state": "open"}))
    pull = next((entry for entry in pulls if entry["head"]["ref"] == branch), None)
    if pull is None:
        pull = api(endpoint, infra + "/pulls", method="POST", body={
            "base": "main", "head": branch, "title": title,
            "body": "Validated in Omada Woodpecker pipeline " + os.environ["CI_PIPELINE_URL"],
        })
    api(endpoint, infra + f"/pulls/{pull['number']}/merge", method="POST", body={
        "Do": "merge", "head_commit_id": pull["head"]["sha"],
        "merge_when_checks_succeed": True, "delete_branch_after_merge": True,
    })
    print(f"Infra PR #{pull['number']} queued for merge after its required checks")


if __name__ == "__main__":
    main()

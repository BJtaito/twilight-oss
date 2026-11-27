import hashlib
import json
import unittest

from twilight.plugins.manifest import PluginManifest
from twilight.tooling.release import GitHubReleaseClient, ReleaseClientError
from twilight.tooling.spec import ToolInstallationSpec

from test_tool_manager import managed_plugin


class FakeResponse:
    def __init__(self, document, url="https://api.github.com/repos/example/managed-tool/releases/tags/v1.2.3"):
        self.payload = json.dumps(document).encode("utf-8")
        self.url = url

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def read(self, size=-1):
        return self.payload[:size] if size >= 0 else self.payload

    def geturl(self):
        return self.url


class FakeOpener:
    def __init__(self, response):
        self.response = response

    def open(self, request, timeout):
        return self.response


class GitHubReleaseClientTests(unittest.TestCase):
    def test_exact_asset_and_github_sha256_digest_are_selected(self):
        digest = hashlib.sha256(b"asset").hexdigest()
        response = FakeResponse(
            {
                "tag_name": "v1.2.3",
                "draft": False,
                "assets": [
                    {
                        "name": "tool.zip",
                        "browser_download_url": "https://github.com/example/managed-tool/releases/download/v1.2.3/tool.zip",
                        "size": 5,
                        "digest": f"sha256:{digest}",
                    }
                ],
            }
        )
        plugin = managed_plugin()
        spec = ToolInstallationSpec.from_manifest(plugin)
        asset = GitHubReleaseClient(opener=FakeOpener(response)).resolve(
            spec, spec.asset_for(next(iter(spec.assets)))
        )
        self.assertEqual(asset.name, "tool.zip")
        self.assertEqual(asset.sha256, digest)

    def test_similarly_named_asset_is_not_accepted(self):
        response = FakeResponse(
            {
                "tag_name": "v1.2.3",
                "draft": False,
                "assets": [
                    {
                        "name": "tool-debug.zip",
                        "browser_download_url": "https://github.com/example/tool-debug.zip",
                        "size": 5,
                    }
                ],
            }
        )
        spec = ToolInstallationSpec.from_manifest(managed_plugin())
        with self.assertRaisesRegex(ReleaseClientError, "exactly one"):
            GitHubReleaseClient(opener=FakeOpener(response)).resolve(
                spec, spec.asset_for(next(iter(spec.assets)))
            )


if __name__ == "__main__":
    unittest.main()

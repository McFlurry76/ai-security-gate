import crypto from "node:crypto";

/**
 * Single source of truth for pinned official security scanner releases and verified SHA-256 checksums.
 */
export const PINNED_TOOL_RELEASES = {
  opengrep: {
    tag: "v2.1.0",
    repo: "opengrep/opengrep",
    win32_x64: {
      assetName: "opengrep_windows_x86.zip",
      url: "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_windows_x86.zip",
      sha256: "de250811f7209619e4fdafff55e5f13cb24a70c9cb0ea86435c2c92393ea04ab"
    },
    linux_x64: {
      assetName: "opengrep_linux_x86",
      url: "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86",
      sha256: "d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974"
    }
  },
  gitleaks: {
    tag: "v8.30.1",
    repo: "gitleaks/gitleaks",
    linux_x64: {
      assetName: "gitleaks_8.30.1_linux_x64.tar.gz",
      url: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
      sha256: "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
    }
  },
  trivy: {
    tag: "v0.76.2",
    repo: "aquasecurity/trivy",
    linux_x64: {
      assetName: "trivy_0.76.2_Linux-64bit.tar.gz",
      url: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz",
      sha256: "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf"
    }
  }
};

/**
 * Verifies a Buffer against a lowercase hexadecimal SHA-256 digest.
 */
export function verifyBufferSha256(buffer, expectedSha256) {
  const expected = String(expectedSha256 || "").trim().toLowerCase();
  const actual = crypto.createHash("sha256").update(buffer).digest("hex").toLowerCase();
  return {
    ok: Boolean(expected) && actual === expected,
    actual,
    expected
  };
}

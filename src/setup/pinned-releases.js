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
      sha256: "de250811f7209619e4fdafff55e5f13cb24a70c9cb0ea86435c2c92393ea04ab",
      kind: "zip",
      binaryName: "opengrep.exe"
    },
    linux_x64: {
      assetName: "opengrep_linux_x86",
      url: "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86",
      sha256: "d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974",
      kind: "binary",
      binaryName: "opengrep"
    },
    linux_arm64: {
      assetName: "opengrep_linux_aarch64",
      url: "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_aarch64",
      sha256: "3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092",
      kind: "binary",
      binaryName: "opengrep"
    },
    darwin_x64: {
      assetName: "opengrep_osx_x86",
      url: "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_osx_x86",
      sha256: "4009b6fa5c45e027835b54837eedf7aa5ea7d778c77a9f98f27cfbc463b2a0da",
      kind: "binary",
      binaryName: "opengrep"
    },
    darwin_arm64: {
      assetName: "opengrep_osx_arm64",
      url: "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_osx_arm64",
      sha256: "0beb60121c3f1702c0aee34c0a7ca02599902f16676f54e4a95f317838f19bdd",
      kind: "binary",
      binaryName: "opengrep"
    }
  },
  gitleaks: {
    tag: "v8.30.1",
    repo: "gitleaks/gitleaks",
    win32_x64: {
      assetName: "gitleaks_8.30.1_windows_x64.zip",
      url: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip",
      sha256: "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
      kind: "zip",
      binaryName: "gitleaks.exe"
    },
    win32_arm64: {
      assetName: "gitleaks_8.30.1_windows_arm64.zip",
      url: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_arm64.zip",
      sha256: "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f",
      kind: "zip",
      binaryName: "gitleaks.exe"
    },
    linux_x64: {
      assetName: "gitleaks_8.30.1_linux_x64.tar.gz",
      url: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
      sha256: "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
      kind: "tar.gz",
      binaryName: "gitleaks"
    },
    linux_arm64: {
      assetName: "gitleaks_8.30.1_linux_arm64.tar.gz",
      url: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz",
      sha256: "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
      kind: "tar.gz",
      binaryName: "gitleaks"
    },
    darwin_x64: {
      assetName: "gitleaks_8.30.1_darwin_x64.tar.gz",
      url: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_x64.tar.gz",
      sha256: "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
      kind: "tar.gz",
      binaryName: "gitleaks"
    },
    darwin_arm64: {
      assetName: "gitleaks_8.30.1_darwin_arm64.tar.gz",
      url: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_arm64.tar.gz",
      sha256: "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
      kind: "tar.gz",
      binaryName: "gitleaks"
    }
  },
  trivy: {
    tag: "v0.76.2",
    repo: "aquasecurity/trivy",
    win32_x64: {
      assetName: "trivy_0.76.2_windows-64bit.zip",
      url: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_windows-64bit.zip",
      sha256: "691f737a7e5566a673c3a74dab9160552ec32101e953b659e5c77443d16dddb6",
      kind: "zip",
      binaryName: "trivy.exe"
    },
    linux_x64: {
      assetName: "trivy_0.76.2_Linux-64bit.tar.gz",
      url: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz",
      sha256: "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf",
      kind: "tar.gz",
      binaryName: "trivy"
    },
    linux_arm64: {
      assetName: "trivy_0.76.2_Linux-ARM64.tar.gz",
      url: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-ARM64.tar.gz",
      sha256: "ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3",
      kind: "tar.gz",
      binaryName: "trivy"
    },
    darwin_x64: {
      assetName: "trivy_0.76.2_macOS-64bit.tar.gz",
      url: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_macOS-64bit.tar.gz",
      sha256: "e08bb9ea449ecf66c6bfb03cbb8697c503ff33d35fc585c9747e3eaeb7ed4c7b",
      kind: "tar.gz",
      binaryName: "trivy"
    },
    darwin_arm64: {
      assetName: "trivy_0.76.2_macOS-ARM64.tar.gz",
      url: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_macOS-ARM64.tar.gz",
      sha256: "ae7ea358326960406b703c77b2ac490190797d80b306b5b50c2a27221da0a5b8",
      kind: "tar.gz",
      binaryName: "trivy"
    }
  }
};

/**
 * Resolves the pinned release asset spec for a tool, platform, and CPU architecture.
 */
export function getPinnedReleaseSpec(toolId, platform = process.platform, arch = process.arch) {
  const release = PINNED_TOOL_RELEASES[toolId];
  if (!release) return null;
  const normArch = arch === "arm64" ? "arm64" : (arch === "x64" ? "x64" : arch);
  const key = `${platform}_${normArch}`;
  const spec = release[key];
  if (!spec) return null;
  return {
    toolId,
    tag: release.tag,
    repo: release.repo,
    key,
    ...spec
  };
}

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

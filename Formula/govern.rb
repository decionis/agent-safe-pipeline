# The govern formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the static binary the release built for
# this platform; nothing is compiled and no toolchain is needed. The same
# archive is what govern/install.sh downloads and verifies.
class Govern < Formula
  desc "Workflow gate: one Decionis verdict before a CI step runs, with a signed record"
  homepage "https://github.com/decionis/agent-safe-pipeline/tree/master/govern"
  version "2.2.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.0.0/govern-2.2.0-darwin-arm64.tar.gz"
      sha256 "1621c2108971451193256262e9c8c7205632a5b4a974cecfee2621a75b2b0a4c"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.0.0/govern-2.2.0-darwin-x64.tar.gz"
      sha256 "4fc2444c9c393e2977f0ea511397ec47769b8465bc67ac4e142624a65ce7bbb8"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.0.0/govern-2.2.0-linux-arm64.tar.gz"
      sha256 "99a9dc4b764bbdb3751525bab178fb3d2f21298a13eb5be55d509196795f0ab3"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.0.0/govern-2.2.0-linux-x64.tar.gz"
      sha256 "2ea7d8c0ce6ed762d69845a80320fc8c3e75d37d3a894f09fee79fb903b6d6c7"
    end
  end

  def install
    libexec.install Dir["*"]
    bin.install_symlink libexec/"govern"
  end

  test do
    assert_equal "govern #{version}", shell_output("#{bin}/govern version").strip
    # A shadow step without a key is inert: the command runs, nothing is
    # recorded, and the step ends with the command's own exit code.
    assert_match "shadow", shell_output("#{bin}/govern run --mode shadow --host generic -- true")
  end
end

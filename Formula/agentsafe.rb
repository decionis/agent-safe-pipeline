# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agent-safe-pipeline"
  version "0.11.2"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.8.0/agentsafe-0.11.2-darwin-arm64.tar.gz"
      sha256 "f8876cf2c053f741cefcd17b692648cfb6018a68e05ddfd55ac07f9b33496064"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.8.0/agentsafe-0.11.2-darwin-x64.tar.gz"
      sha256 "6357e16934ea8c6eba26885ab52245901c2c092d21aaae9dacfb1d2b8970e684"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.8.0/agentsafe-0.11.2-linux-arm64.tar.gz"
      sha256 "ac5d2ee801b70bb538bf1accd2070ff6c4b99e86c55314a6534ee2b786bf752d"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.8.0/agentsafe-0.11.2-linux-x64.tar.gz"
      sha256 "94694acd5df6b6e75ebbe67f9796c31c6b15ad22bf4575a9da52b15ace9c5b24"
    end
  end

  def install
    libexec.install Dir["*"]
    bin.install_symlink libexec/"agentsafe"
  end

  test do
    assert_equal version.to_s, shell_output("#{bin}/agentsafe version").strip
    # The doctor passes offline against the demo authority: the binary, the
    # configuration and the evidence settings are checked, the network is not.
    assert_match "Ready to govern.", shell_output("#{bin}/agentsafe doctor --upstream http://127.0.0.1:1 --no-network")
  end
end

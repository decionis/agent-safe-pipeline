# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agent-safe-pipeline"
  version "0.11.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.1/agentsafe-0.11.0-darwin-arm64.tar.gz"
      sha256 "0a72421eac17368eda5c318aa331f83f0427a8d30d121f3b284f00c9df4751f8"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.1/agentsafe-0.11.0-darwin-x64.tar.gz"
      sha256 "0493674c656f2f26b293e88cd7c8cd3809f4bb984c4af7800bdf0a192040bf3b"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.1/agentsafe-0.11.0-linux-arm64.tar.gz"
      sha256 "c46368a48ffff6244abc64202114046eb3ad5884401d1c1dc91bb035b356ece5"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.1/agentsafe-0.11.0-linux-x64.tar.gz"
      sha256 "e8ce34dbf99f68360b2af502688b75558d0b855d13c0318ad00edd97598f6fbe"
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

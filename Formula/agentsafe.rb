# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agent-safe-pipeline"
  version "0.11.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.2/agentsafe-0.11.1-darwin-arm64.tar.gz"
      sha256 "6c61a1a833683fbdb61c71b13710b549f4846b825b29287cda18e7f0b1e3ce5f"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.2/agentsafe-0.11.1-darwin-x64.tar.gz"
      sha256 "be99301fa25a5cebf5ee6def0f5fea5df33792ad09eed2947db0150f85f4640c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.2/agentsafe-0.11.1-linux-arm64.tar.gz"
      sha256 "745d12e4dac9acb6b5b3a159640802177f8cbe434db84f1af87a405212160c57"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.2/agentsafe-0.11.1-linux-x64.tar.gz"
      sha256 "6d9fc6d6dd374536da8c44d57af830fcecefd4b58458234a3760ba97c18df4ea"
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

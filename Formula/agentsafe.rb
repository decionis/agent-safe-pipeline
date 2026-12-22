# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agent-safe-pipeline"
  version "1.1.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.1.0/agentsafe-1.1.0-darwin-arm64.tar.gz"
      sha256 "8e70634990322961a87f494ef5f63c44c7570879bff6ec0238fef862f48340eb"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.1.0/agentsafe-1.1.0-darwin-x64.tar.gz"
      sha256 "039ec69ddf673c4c66698afd83f9fe441ac84f24e4d810aa95ec891913d584ee"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.1.0/agentsafe-1.1.0-linux-arm64.tar.gz"
      sha256 "3e9ea67fc0dab43e974463914b1dab94e41c39e65354fa0edb34f7b1a6d71b00"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.1.0/agentsafe-1.1.0-linux-x64.tar.gz"
      sha256 "bbb0fcff93171f77de0fd45f8a37146afc3bfaa181da1e403843916c6330227e"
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

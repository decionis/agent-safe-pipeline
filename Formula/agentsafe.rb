# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agent-safe-pipeline"
  version "1.0.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.0.0/agentsafe-1.0.0-darwin-arm64.tar.gz"
      sha256 "ed36afc930a8537eadf26b80c9ddce215915e3a1cbd4ca99252c3219b33b0860"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.0.0/agentsafe-1.0.0-darwin-x64.tar.gz"
      sha256 "ed150613c37e17d7a51b34883139075f9a8313984fa53a4361475dc73147a787"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.0.0/agentsafe-1.0.0-linux-arm64.tar.gz"
      sha256 "1f3b51b9bdf78542caa2fafb1c6676334ed808b4bdedabf727c3c9be95f3cb74"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.0.0/agentsafe-1.0.0-linux-x64.tar.gz"
      sha256 "4bfb9667247edbfd4074d078b67046f094061a3c45da48c25a3fa71315416892"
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

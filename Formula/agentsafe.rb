# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on Intel macOS, a launcher with the pinned Node release beside
# it); nothing is compiled and no Node needs to be installed. The same
# archive is what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agent-safe-pipeline"
  version "0.10.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.0/agentsafe-0.10.0-darwin-arm64.tar.gz"
      sha256 "80e69bfbe3231603e778fb324fb0c5b20f501c02c929f8ced33e17459ecf40ce"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.0/agentsafe-0.10.0-darwin-x64.tar.gz"
      sha256 "ec7b3e9cec59f6dbb1c5c994f2c1b920afecdd6f29c1fb7211e6effa3515f055"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.0/agentsafe-0.10.0-linux-arm64.tar.gz"
      sha256 "d0fe9e941dc47e658a4ad82b038a7cf9323905b417f74a43a8d17aebeea4c9cc"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.0/agentsafe-0.10.0-linux-x64.tar.gz"
      sha256 "bab59b088713494110a0facd97eb2010e665bef8ee83ebf1e72cda1256458771"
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

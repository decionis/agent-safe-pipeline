# The AgentSafe formula, rendered by scripts/RenderHomebrewFormula.mjs from a
# release's SHA256SUMS. It installs the executable the release built for this
# platform (on macOS, a launcher with the pinned Node release beside it);
# nothing is compiled and no Node needs to be installed. The same archive is
# what packaging/install.sh downloads and verifies.
class Agentsafe < Formula
  desc "Execution-authority gateway: intercepts consequential actions and enforces Decionis verdicts"
  homepage "https://github.com/decionis/agent-safe-pipeline"
  version "1.2.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.2.0/agentsafe-1.2.0-darwin-arm64.tar.gz"
      sha256 "ca5669cdcabfe8db396fc88e8ae8e9790302ec03fd9404a9905805c5dd1cdf35"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.2.0/agentsafe-1.2.0-darwin-x64.tar.gz"
      sha256 "f2f7e966d317c742233fbf59e8f957970599f070bf3e9c3cf91413d9dee18874"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.2.0/agentsafe-1.2.0-linux-arm64.tar.gz"
      sha256 "8b9140a324d8e192457c86653c2dbf9e1adf9e0f466b76dce64cd20f8d001bf1"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.2.0/agentsafe-1.2.0-linux-x64.tar.gz"
      sha256 "6f017044dfe5e65f91b8772eb1da1002b8e47b0318fc5341493a63dacbef35e6"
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

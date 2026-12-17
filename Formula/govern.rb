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
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.1/govern-2.2.0-darwin-arm64.tar.gz"
      sha256 "1815cccea579b75256960b487d36e46819432bcc6c038bdfce53849a7dee916f"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.1/govern-2.2.0-darwin-x64.tar.gz"
      sha256 "826369d70364028e1dd823036a3499cf2b61f7eaaa765835cd446cc424801f7d"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.1/govern-2.2.0-linux-arm64.tar.gz"
      sha256 "80aca01f5fcbdf5e08edef37065e609259992c7c3200f3a23f6f5df3be99cf2a"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.1/govern-2.2.0-linux-x64.tar.gz"
      sha256 "a259485102a66775c07923ee1360ea41b81c759ce9f02985dacbe9742a24a0c4"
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

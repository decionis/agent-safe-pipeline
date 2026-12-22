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
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.2.0/govern-2.2.0-darwin-arm64.tar.gz"
      sha256 "5e83181384d70dd52ec57c65bc841fb23108885ddeafa87a7e65b27ab7ae927c"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.2.0/govern-2.2.0-darwin-x64.tar.gz"
      sha256 "a04473188013a97cbcfba1e7082718a0eae23490c4acc4dfd7d5f0c0510cfc82"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.2.0/govern-2.2.0-linux-arm64.tar.gz"
      sha256 "4dcee9191c3107f0fe599d7cc33207d0ce56be519c72fe2130e07b4aa055408e"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v1.2.0/govern-2.2.0-linux-x64.tar.gz"
      sha256 "447039a25d800c6c4b78346335df0d0786a35ef1d892b7ffe11425fc9c68f1e2"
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

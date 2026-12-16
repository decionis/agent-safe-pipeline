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
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.0/govern-2.2.0-darwin-arm64.tar.gz"
      sha256 "f42c77f20ec65909d5a6246dd12c734a95948c9a6410312a0777758cbec5dfc2"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.0/govern-2.2.0-darwin-x64.tar.gz"
      sha256 "e16da760adcc2bc3594f4577ee34319fdd9e6256a0c4c5ca335735be305cc191"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.0/govern-2.2.0-linux-arm64.tar.gz"
      sha256 "69feefe912eedddd32d4e2fcfbd27888146d40e2c5b8f331a5789ab6f2f7b308"
    end
    on_intel do
      url "https://github.com/decionis/agent-safe-pipeline/releases/download/v0.7.0/govern-2.2.0-linux-x64.tar.gz"
      sha256 "dd6911ce069bebfb030fc02d066310ca7b3f274e07715c55bca0bbcb356f5b93"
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

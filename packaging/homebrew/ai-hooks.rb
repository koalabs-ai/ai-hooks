# Tap formula (koalabs-ai/homebrew-tap/Formula/ai-hooks.rb), filled for v0.3.0 from the release's
# checksums.txt; on a new release update version and the four sha256 values. Untested here: Homebrew is not installed on this machine.
class AiHooks < Formula
  desc "Command guard and output redactor that keep secrets out of AI agent transcripts"
  homepage "https://github.com/koalabs-ai/ai-hooks"
  version "0.3.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/koalabs-ai/ai-hooks/releases/download/v#{version}/ai-hooks_#{version}_darwin_arm64.tar.gz"
      sha256 "406b240f568ab070b2869035c7fd50613ff687692d67b7028f049fce13741b64"
    end
    on_intel do
      url "https://github.com/koalabs-ai/ai-hooks/releases/download/v#{version}/ai-hooks_#{version}_darwin_amd64.tar.gz"
      sha256 "d3dc7c19b71051302a53a1d20edb6c85efe5b6055be04ec385626692a6d8bd23"
    end
  end
  on_linux do
    on_arm do
      url "https://github.com/koalabs-ai/ai-hooks/releases/download/v#{version}/ai-hooks_#{version}_linux_arm64.tar.gz"
      sha256 "95a552460d2ca4edf769e99cdb61016558ca9e0ddfc3a28a628657c6e55b162c"
    end
    on_intel do
      url "https://github.com/koalabs-ai/ai-hooks/releases/download/v#{version}/ai-hooks_#{version}_linux_amd64.tar.gz"
      sha256 "8b35e853dd4dce80256ac2a4355c622951104dbfb97208e7629095cca62d44e4"
    end
  end

  def install
    bin.install "ai-hooks"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ai-hooks version")
    assert_match "REDACTED:aws-access-key", pipe_output("#{bin}/ai-hooks redact", "AKIAIOSFODNN7EXAMPLE\n")
  end
end

class SafeMigrate < Formula
  desc "Check PostgreSQL migrations against a synchronized database baseline"
  homepage "https://github.com/dsecurity49/safe-migrate"
  version "0.18.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/dsecurity49/safe-migrate/releases/download/v#{version}/safe-migrate-aarch64-apple-darwin.tar.gz"
      sha256 "6a472cc2959954679ac91a51c81d25b130b7b7fcd0a74f55b78895bd54a72c87"
    end

    on_intel do
      url "https://github.com/dsecurity49/safe-migrate/releases/download/v#{version}/safe-migrate-x86_64-apple-darwin.tar.gz"
      sha256 "a24bda9a13b61f0985e66a4f9819ac4933b32aaa963812c74e855df2d8bbe6f7"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/dsecurity49/safe-migrate/releases/download/v#{version}/safe-migrate-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "b8b165ca5ab42bd43b13138c2026d11e129012fbfce7f95f7c90409b772dd830"
    end

    on_intel do
      url "https://github.com/dsecurity49/safe-migrate/releases/download/v#{version}/safe-migrate-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "c851a0f29465f5f22068127f1edc49a70dbd08e25df9fad93b53638ad0047641"
    end
  end

  def install
    bin.install "safe-migrate"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/safe-migrate --version")
  end
end

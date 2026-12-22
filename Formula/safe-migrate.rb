class SafeMigrate < Formula
  desc "Check PostgreSQL migrations against a synchronized database baseline"
  homepage "https://github.com/dsecurity49/safe-migrate"
  version "0.17.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/dsecurity49/safe-migrate/releases/download/v#{version}/safe-migrate-aarch64-apple-darwin.tar.gz"
      sha256 "28d003ccd70dda8ff1c66c96567303a04c12e8200663e0d458a7452d2c3be622"
    end

    on_intel do
      url "https://github.com/dsecurity49/safe-migrate/releases/download/v#{version}/safe-migrate-x86_64-apple-darwin.tar.gz"
      sha256 "18f211168f3f5631eea159753cb5dcc3176c1f747b578f5c4638eb26897c8ea8"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/dsecurity49/safe-migrate/releases/download/v#{version}/safe-migrate-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "00f2fb7e41e3f3b587c59703dc4840bf295a30ad74af6b8705aa8c6acfde147e"
    end

    on_intel do
      url "https://github.com/dsecurity49/safe-migrate/releases/download/v#{version}/safe-migrate-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "ed9342059a8eb32fc5c7f6da8b0eab7c62de366d11636c3f7bec56b7ab329b18"
    end
  end

  def install
    bin.install "safe-migrate"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/safe-migrate --version")
  end
end

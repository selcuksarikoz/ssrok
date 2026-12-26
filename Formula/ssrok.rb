class Ssrok < Formula
  desc "Blazing fast secure reverse proxy tunnel"
  homepage "https://github.com/selcuksarikoz/ssrok"
  version "0.3.1"
  
  if OS.mac?
    if Hardware::CPU.arm?
      url "https://github.com/selcuksarikoz/ssrok/releases/download/v0.3.1/ssrok-darwin-arm64"
      sha256 "bb0368e39f089acd8c4342e9491fb2382b2c829caf65fa7b6e0ca8aa3f1db13f"
    else
      url "https://github.com/selcuksarikoz/ssrok/releases/download/v0.3.1/ssrok-darwin-amd64"
      sha256 "e67b039757166e43f28c524f052c0f5040a7f7b21aaa5c0dccd0264b516a9ba7"
    end
  elsif OS.linux?
    if Hardware::CPU.arm?
      url "https://github.com/selcuksarikoz/ssrok/releases/download/v0.3.1/ssrok-linux-arm64"
      sha256 "3289317ee6a12d5583718f55628dac815a469bea4f12aec104aaff2deb2ee5d0"
    else
      url "https://github.com/selcuksarikoz/ssrok/releases/download/v0.3.1/ssrok-linux-amd64"
      sha256 "dd6b33c55778df24e155c4861bba51f4294676c23bd79034a4c32d8825dd6b21"
    end
  end

  def install
    bin.install Dir["*"].first => "ssrok"
  end

  test do
    system "#{bin}/ssrok", "--help"
  end
end

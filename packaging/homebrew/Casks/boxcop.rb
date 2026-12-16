cask "boxcop" do
  version "1.1.2"
  sha256 "cde00dd47da0ae694056f1abafaf72c64ba8ceb4aac6a4254091818cd4f4cd65"

  url "https://github.com/LIT-Protocol/boxcop/releases/download/v#{version}/BoxCop-#{version}-arm64.dmg"
  name "BoxCop"
  desc "Local guardrails for AI coding agents and package installs"
  homepage "https://boxcop.litprotocol.com/"

  livecheck do
    url :url
    strategy :github_latest
  end

  auto_updates true
  depends_on arch: :arm64
  depends_on macos: :sonoma

  app "BoxCop.app"

  uninstall quit: "local.sentinel.endpoint"

  zap trash: [
    "~/Library/Application Support/BoxCop",
    "~/Library/Caches/local.sentinel.endpoint",
    "~/Library/HTTPStorages/local.sentinel.endpoint",
    "~/Library/HTTPStorages/local.sentinel.endpoint.binarycookies",
    "~/Library/Preferences/local.sentinel.endpoint.plist",
  ]

  caveats <<~EOS
    Before uninstalling or zapping BoxCop, open BoxCop -> Settings ->
    "Remove BoxCop's integrations" and wait until BoxCop confirms
    "You can now delete BoxCop." so ~/.npmrc, agent hooks, and the macOS
    network filter are cleanly restored. Keep BoxCop installed and retry
    if removal reports an error.

    Network extension history under
    /Library/Application Support/BoxCopNetwork.noindex requires administrator
    privileges to remove manually.
  EOS
end

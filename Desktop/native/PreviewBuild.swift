import Foundation

// Trust only the intersection of two independently fetched public GitHub records.
// This is deliberately not the trust model for the signed distribution channel.
struct PreviewBuild: Equatable {
    typealias JSON = [String: Any]
    static let repository = "https://api.github.com/repos/uber/ADR"
    static let repositoryID = 1215280164
    static let workflowID = 376504928
    static let tag = "desktop-preview"
    static let zip = "ADR-Community-macos-\(UpdateChannel.architecture).zip"
    static let url = "https://github.com/uber/ADR/releases/download/\(tag)/\(zip)"
    static let maximumSize = 128 * 1024 * 1024

    let run: Int
    let number: Int
    let revision: String
    let digest: String
    let size: Int

    enum Issue: Error { case unavailable, mismatch, download, location, install }

    static func latest(_ result: JSON, after current: Int) throws -> (run: Int, number: Int, sha: String)? {
        guard let runs = result["workflow_runs"] as? [JSON], runs.count == 1, let item = runs.first,
              item["workflow_id"] as? Int == workflowID, item["path"] as? String == ".github/workflows/desktop.yml",
              item["head_branch"] as? String == "desktop-dev", item["event"] as? String == "push",
              item["conclusion"] as? String == "success", item["status"] as? String == "completed",
              let run = item["id"] as? Int, run > 0, let number = item["run_number"] as? Int, number > 0,
              let sha = item["head_sha"] as? String, isHex(sha, length: 40) else { throw Issue.mismatch }
        for field in ["repository", "head_repository"] {
            guard let repo = item[field] as? JSON, repo["id"] as? Int == repositoryID,
                  repo["full_name"] as? String == "uber/ADR" else { throw Issue.mismatch }
        }
        return number > current ? (run, number, sha) : nil
    }

    private static func isHex(_ text: String, length: Int) -> Bool {
        text.utf8.count == length && text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    init(build: (run: Int, number: Int, sha: String), artifacts: JSON, release: JSON) throws {
        let name = "ADR-Desktop-dev-macos-\(UpdateChannel.architecture)-\(build.sha).zip"
        guard release["tag_name"] as? String == Self.tag, release["prerelease"] as? Bool == true,
              release["draft"] as? Bool == false, let assets = release["assets"] as? [JSON],
              let list = artifacts["artifacts"] as? [JSON] else { throw Issue.mismatch }
        let matches = list.filter { $0["name"] as? String == name }
        let published = assets.filter { $0["name"] as? String == Self.zip }
        guard matches.count == 1, let artifact = matches.first, artifact["expired"] as? Bool == false,
              let source = artifact["workflow_run"] as? JSON, source["id"] as? Int == build.run,
              source["head_sha"] as? String == build.sha, source["head_branch"] as? String == "desktop-dev",
              source["repository_id"] as? Int == Self.repositoryID,
              source["head_repository_id"] as? Int == Self.repositoryID,
              let hash = artifact["digest"] as? String, hash.hasPrefix("sha256:"),
              Self.isHex(String(hash.dropFirst(7)), length: 64),
              let size = artifact["size_in_bytes"] as? Int, (1...Self.maximumSize).contains(size),
              published.count == 1, let asset = published.first, asset["state"] as? String == "uploaded",
              asset["browser_download_url"] as? String == Self.url,
              asset["digest"] as? String == hash, asset["size"] as? Int == size else { throw Issue.mismatch }
        run = build.run; number = build.number; revision = build.sha
        self.digest = String(hash.dropFirst(7)); self.size = size
    }

    func matches(_ info: JSON) -> Bool {
        info["CFBundleIdentifier"] as? String == "org.adr.Desktop" && info["CFBundleExecutable"] as? String == "ADR"
            && info["CFBundleVersion"] as? String == String(number) && info["ADRSourceRevision"] as? String == revision
            && info["ADRBuildChannel"] as? String == "development" && info["ADRPreviewUpdates"] as? Bool == true
    }
}

#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
release_version="1.1.0"
release_dir="$project_dir/build/mybb-mcp-$release_version"
vendor_dir="$project_dir/build/runtime-vendor"
archive_path="$project_dir/build/mybb-mcp-$release_version.zip"

rm -rf "$release_dir" "$vendor_dir" "$archive_path"
mkdir -p "$release_dir/Upload/inc/plugins/mybb_mcp"
COMPOSER_VENDOR_DIR="$vendor_dir" composer install --no-dev --classmap-authoritative --no-interaction --working-dir="$project_dir"
cp -R "$project_dir/Upload/." "$release_dir/Upload/"
cp -R "$vendor_dir" "$release_dir/Upload/inc/plugins/mybb_mcp/vendor"
cp "$project_dir/README.md" "$project_dir/SECURITY.md" "$project_dir/CHANGELOG.md" "$project_dir/LICENSE" "$release_dir/"
MCP_RELEASE_BOOTSTRAP="$release_dir/Upload/inc/plugins/mybb_mcp/bootstrap.php" php -r 'set_error_handler(static function (int $severity, string $message): never { throw new ErrorException($message, 0, $severity); }); define("IN_MYBB", 1); require getenv("MCP_RELEASE_BOOTSTRAP"); exit(class_exists("MybbMcp\\Database\\SchemaInstaller") && class_exists("Mcp\\Server") ? 0 : 1);'
(cd "$project_dir/build" && zip -qr "mybb-mcp-$release_version.zip" "mybb-mcp-$release_version")
echo "$archive_path"

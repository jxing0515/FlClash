#!/usr/bin/env bash
set -euo pipefail
: "${GITHUB_ACTIONS:?Only run in the disposable Actions checkout}"
test "$GITHUB_ACTIONS" = true && git diff --quiet || exit 1

sed -i "/^import 'dart:ffi' show DynamicLibrary;$/d" lib/providers/action.dart
sed -i "s/return concordLibraryOf(DynamicLibrary.open('libconcord.so'));/throw UnsupportedError('No Android service in a browser');/" lib/providers/actions/setup.dart
cat > lib/core/api/channels/ffi_channel.dart <<'DART'
import 'package:bridge/bridge.dart';

typedef ConcordLibrary = CoreFunctions;
DART

cat > lib/common/windows_elevation.dart <<'DART'
abstract interface class WindowsElevation {
  bool run(String command, String arguments);
}

WindowsElevation? get windowsElevation => null;
DART

cat > lib/models/rule_table.dart <<'DART'
class RuleTable {
  final List<(String, String)> _rules;

  RuleTable.fromJson(Object? result)
    : _rules = [
        for (final rule in (result as Map)['rules'] as List)
          (rule['type'] as String, rule['payload'] as String),
      ];

  int get length => _rules.length;

  bool holds(int index, {required String type, required String payload}) =>
      index >= 0 && index < length && _rules[index] == (type, payload);
}
DART

sed -i 's/pushClipRSuperellipse(_outline);/pushClipRSuperellipse(_outline, clipBehavior: ui.Clip.antiAlias);/' plugins/prism_ui/lib/liquid_glass.dart
sed -i -E "s/HostKind.of\(Platform.operatingSystem\)/HostKind.desktop/; s/=> Platform.is(Windows|MacOS|Android|Linux|IOS);/=> false;/; s/=> Platform.operatingSystem == 'ohos';/=> false;/" lib/common/system.dart
sed -i 's/SupportPlatform.of(Platform.operatingSystem)/SupportPlatform.Linux/' lib/enum/enum.dart
sed -i 's/final TransferableTypedData _answer;/final Uint8List _answer;/;s/TransferableTypedData.fromList(\[answer\])/answer/;s/_answer.materialize().asUint8List()/_answer/;s/const coreOffloadBytes = .*/const coreOffloadBytes = 1 << 30;/;s/const coreEventOffloadBytes = .*/const coreEventOffloadBytes = 1 << 30;/' lib/core/api/core_client.dart
sed -i -E 's/Int64List\(([^)]*)\)/List<int>.filled(\1, 0)/g; s/Int64List/List<int>/g' lib/core/api/connection_book.dart lib/providers/app.dart lib/models/connection_log.dart lib/models/tracker_speed_sampler.dart lib/views/connection/connection_poller.dart
python3 - <<'PY'
from pathlib import Path
path = Path("lib/core/api/proxy_worker.dart")
text = path.read_text()
start = text.index("  void _enqueue(Object message) {")
end = text.index("  void _failWorker(", start)
path.write_text(text[:start] + """  final _local = _ProxyWorkerState();

  void _enqueue(Object message) {
    scheduleMicrotask(() {
      if (_closed) return;
      try {
        if (message is ProxyUpdate) _local.apply(message);
        if (message is _BuildRequest) _onMessage(_local.build(message));
      } catch (error, stackTrace) {
        _failWorker(error, stackTrace);
      }
    });
  }

""" + text[end:])
PY
git diff --name-only -- lib/ > reports/overlay.files
git -C plugins/prism_ui diff --name-only | sed s@^@plugins/prism_ui/@ >> reports/overlay.files
cat reports/overlay.files
test "$(wc -l < reports/overlay.files)" -eq 15

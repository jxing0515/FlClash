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

def replace(file, old, new):
    path = Path("lib") / file
    text = path.read_text()
    assert text.count(old) == 1, file
    path.write_text(text.replace(old, new))

def section(file, start, end, replacement):
    text = (Path("lib") / file).read_text()
    first = text.index(start)
    replace(file, text[first:text.index(end, first)], replacement)

replace("enum/enum.dart", "networkTakeover(platforms: desktopPlatforms)", "networkTakeover(platforms: [])")
replace("common/system.dart", "HostKind.desktop => values.toSet().difference(const {",
        "HostKind.desktop => values.toSet().difference(const {tailscale, selfUpdate, minimizeOnExit,")
section("views/tools.dart", "        if (system.isDesktop) const _HotkeyItem(),", "        const _GeneralItem(),", "")
replace("views/config/general.dart", "  List<Widget> _inboundItems({", "  List<Widget> inboundItems({")
replace("views/config/general.dart", "items: _inboundItems(", "items: inboundItems(")
section("views/config/general.dart", "      _clashToggle(\n        title: (l) => l.externalController,",
        "      const AuthenticationItem(),", "")
section("views/config/general.dart", "      if (canAutoLaunch && system.isDesktop)",
        "      _appSettingToggle(\n        title: (l) => l.autoRun,", "")
section("views/config/general.dart", "          generateSection(\n            title: appLocalizations.requests,",
        "          generateSection(\n            title: appLocalizations.inbound,", "")
section("views/config/general.dart", "            footer: [\n              appLocalizations.externalControllerDesc,",
        "          ),\n          generateSection(", "            footer: fnosInboundHelp(context),\n")
replace("views/config/general.dart", "class GeneralView extends ConsumerWidget {", """String fnosInboundHelp(BuildContext context) =>
    Localizations.localeOf(context).languageCode == 'zh'
        ? '局域网代理会监听所有网卡并启用认证。请在可信网络使用，客户端需填写此处的账号和密码。关闭共享不会取消认证。'
        : 'LAN proxy listens on all interfaces and requires authentication. Use a trusted network. Disabling sharing keeps authentication on.';

class GeneralView extends ConsumerWidget {""")
replace("views/config/network.dart", "import 'dart:io';", "import 'dart:io';\nimport 'general.dart';")
section("views/config/network.dart", "class NetworkListView extends StatelessWidget {",
        "        generateSection(\n          title: context.appLocalizations.outbound,", """class NetworkListView extends ConsumerWidget {
  const NetworkListView({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final auth = ref.watch(networkSettingProvider.select((s) => s.authentication.enable));
    return SectionsView(
      children: [
        generateSection(
          title: context.appLocalizations.inbound,
          items: const GeneralView().inboundItems(authentication: auth, externalController: false),
          footer: fnosInboundHelp(context),
        ),
""")
replace("common/cidr.dart", "bool isLocalNetworkHost(String host) {", """Uint8List? _webIp(String address) {
  try {
    return Uint8List.fromList(address.contains(':')
        ? Uri.parseIPv6Address(address) : Uri.parseIPv4Address(address));
  } on FormatException {
    return null;
  }
}

bool isLocalNetworkHost(String host) {""")
replace("common/cidr.dart", "InternetAddress.tryParse(host.split('%').first)?.rawAddress",
        "_webIp(host.split('%').first)")
replace("common/cidr.dart", "InternetAddress.tryParse(cidr.substring(0, slash).trim())",
        "_webIp(cidr.substring(0, slash).trim())")
replace("common/cidr.dart", "final raw = address.rawAddress;", "final raw = address;")
replace("common/picker.dart", "FilePicker.pickFile(initialDirectory: await appPath.downloadDirPath)",
        "FilePicker.pickFile()")
replace("common/snowflake.dart", """    return ((timestamp - _twepoch) << _timestampLeftShift) |
        (_workerId << _workerIdShift) |
        _sequence;""", "    return (timestamp - _twepoch) * 4096 + _sequence;")
replace("providers/config.dart", "    final held = state;\n    super.value = value;", """    final held = state;
    if (value != held && hasHost) {
      final changes = settingChanges(topic.name, held, value);
      if (topic.name == 'tailscale' || changes.keys.any((key) =>
          key == '/networkProps/systemProxy' || key.startsWith('/patchClashConfig/tun') ||
          key.startsWith('/patchClashConfig/mitm'))) {
        dialogs.showBanner('fnOS：此操作需要系统服务或额外权限。');
        return;
      }
      if (changes['/networkProps/authentication'] case final Map auth) {
        if (ref.read(patchClashConfigProvider).allowLan &&
            (auth['enable'] != true || (auth['username'] as String).isEmpty || (auth['password'] as String).length < 12)) {
          dialogs.showBanner('请先关闭局域网共享，或填写账号和至少 12 位密码。');
          return;
        }
      }
      if (changes['/patchClashConfig/allow-lan'] == true) {
        dialogs.showBanner('请在「工具 → 网络」查看代理端口和认证账号。');
      }
    }
    super.value = value;""")
replace("providers/actions/profiles.dart", "    status.close();", """    status.close();
    if (ref.read(coreStatusProvider) == CoreStatus.disconnected) {
      await host.client.restartCore();
    }""")
replace("providers/actions/profiles.dart", "  Future<void> updateProfiles() async =>",
        "  Future<void> updateProfiles() async {\n    await _untilCoreSettles();")
replace("providers/actions/profiles.dart", "showUpdateFailures(await host.client.updateSubscriptions());",
        "showUpdateFailures(await host.client.updateSubscriptions());\n  }")
replace("providers/actions/profiles.dart", "    await _landed(host.client.updateResource(ResourceProfile(id: profile.id)));",
        "    await _untilCoreSettles();\n    await _landed(host.client.updateResource(ResourceProfile(id: profile.id)));")
replace("providers/probes.dart", "    final all = targets.toList();", """    final all = targets.toList();
    if (kind == ProbeKind.qualities || all.isEmpty) return;
    unawaited(host.client.tell('probe.manual', {kind.name: all}).catchError((Object error) {
      commonPrint.log(compactError(error), logLevel: LogLevel.warning);
    }));
    _finish?.cancel();
    _finish = Timer(const Duration(seconds: 15), () => _run(HostApi.probeWatch()));""")
replace("providers/probes.dart", "  var _isDue = false;", "  Timer? _finish;\n  var _isDue = false;")
replace("providers/probes.dart", "        _run(call);", "        if (_finish?.isActive != true) _run(call);")
edit = "views/profiles/edit.dart"
replace(edit, "import 'dart:async';", """import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'package:flutter/cupertino.dart' show CupertinoTextField;""")
replace(edit, "enum _ProfileField {", """@JS('readLocalProfile')
external JSPromise<JSString> _readLocalProfile(JSNumber id);

enum _ProfileField {""")
section(edit, "    _updateFileInfo();", "  ({_ProfileField field, String message})? _issue(", """  }

  TextEditingController? _yaml;
  String? _original;

  Future<void> _editProfileFile() async {
    if (_yaml != null || _saving) return;
    final text = await globalState.safeRun(() async =>
        (await _readLocalProfile(widget.profile.id.toJS).toDart).toDart);
    if (!mounted || text == null || _yaml != null) return;
    setState(() {
      _original = text;
      _yaml = TextEditingController(text: text);
    });
  }

""")
section(edit, "    if (url.isEmpty) {", "    if (!url.isUrl) {", "")
replace(edit, "    if (!url.isUrl) {", "    if (url.isNotEmpty && !url.isUrl) {")
section(edit, "  Future<EditorSaved?> _validate(", "  Future<void> _uploadProfileFile()", "")
replace(edit, "    _setFileData(file.bytes);", """    if (!mounted) return;
    setState(() {
      _yaml?.dispose();
      _yaml = null;
      _fileData = file.bytes;
    });""")
replace(edit, "    _fileInfoNotifier.dispose();", "    _yaml?.dispose();")
section(edit, "          _AgeSecretKeyField(\n            controller:", "        ],\n      ),\n      if (isUrl)", "")
section(edit, "      if (isUrl)\n        generateSection(\n          items: [\n            SwitchFormRow(\n              title: appLocalizations.trustSubscription,", "    ];\n    final page = FocusTraversalGroup(", """      if (!isUrl)
        generateSection(items: [
          if (_yaml == null && _fileData == null)
            ListItem(title: Text(appLocalizations.edit), subtitle: const Text('YAML'), onTap: _editProfileFile),
          if (_yaml != null)
            CupertinoTextField(
              controller: _yaml, minLines: 12, maxLines: 24,
              autocorrect: false, enableSuggestions: false,
              smartQuotesType: SmartQuotesType.disabled, smartDashesType: SmartDashesType.disabled,
              onChanged: (text) => setState(() {
                _fileData = text == _original ? null : utf8.encode(text);
              }),
            ),
          if (_yaml == null)
            ListItem(title: Text(appLocalizations.upload),
              subtitle: _fileData == null ? null : Text(_fileData!.length.traffic.show),
              onTap: _uploadProfileFile),
        ]),
""")
replace(edit, "    final fileData = _fileData;", """    final fileData = _fileData;
    if (fileData != null && current.lastUpdateDate != widget.profile.lastUpdateDate) {
      dialogs.showBanner('配置已变更，请重新打开后再保存。');
      return;
    }""")
replace(edit, "        hintText: appLocalizations.required,\n        keyboardType: TextInputType.url,",
        "        hintText: appLocalizations.optional,\n        keyboardType: TextInputType.url,")
section("views/profiles/profiles.dart", "      if (!isCustom)\n        PopupMenuItem(\n          glyph: AppGlyphs.moreCircle,",
        "      PopupMenuItem(\n        danger: true,", """      if (!isUrl && !isCustom)
        PopupMenuItem(
          glyph: AppGlyphs.export,
          label: appLocalizations.exportFile,
          onPressed: () => globalState.safeRun(() => _exportFile(profile.id.toJS, profile.exportFileName.toJS).toDart),
        ),
""")
replace("views/profiles/profiles.dart", "import 'dart:async';", "import 'dart:async';\nimport 'dart:js_interop';")
replace("views/profiles/profiles.dart", "class ProfileItem extends ConsumerWidget {", """@JS('exportLocalProfile')
external JSPromise<JSBoolean> _exportFile(JSNumber id, JSString name);

class ProfileItem extends ConsumerWidget {""")
section(edit, "  void _setFileData(Uint8List data) {", "  @override\n  void dispose() {", "")
replace(edit, "  final _fileInfoNotifier = ValueNotifier<FileInfo?>(null);", "")
replace("providers/database.dart", "expect: file == null ? null : {'url': previous.url},",
        "expect: file == null ? null : {'url': previous.url, 'last_update_date': profileRow(previous)['last_update_date']},")
replace("providers/actions/profiles.dart", "      await profiles.save(", "      final saved = await profiles.save(")
replace("providers/actions/profiles.dart", "        file: file,\n      );", """        file: file,
      );
      if (!saved) throw MessageException('配置已变更，请重新打开后再保存。');""")
PY
cat > lib/common/staged_file.dart <<'DART'
import 'dart:js_interop';
import 'dart:typed_data';

@JS('stageProfile')
external JSPromise<JSString> _stageProfile(JSUint8Array bytes);

Future<T> withStagedFile<T>(List<int> bytes, Future<T> Function(String) use) async {
  final name = await _stageProfile(Uint8List.fromList(bytes).toJS).toDart;
  return use(name.toDart);
}
DART
git diff --name-only -- lib/ > reports/overlay.files
git -C plugins/prism_ui diff --name-only | sed s@^@plugins/prism_ui/@ >> reports/overlay.files
cat reports/overlay.files
test "$(wc -l < reports/overlay.files)" -eq 28

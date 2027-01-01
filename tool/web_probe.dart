import 'dart:convert';
import 'dart:js_interop';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/l10n/l10n.dart';
import 'package:fl_clash/manager/theme_manager.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/pages/home.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/ui/ui.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

@JS('fetchStatus')
external JSPromise<JSString> fetchStatus();

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  const locale = Locale('zh', 'CN');
  loadAppLocalizations(locale);
  final container = ProviderContainer(
    overrides: [
      navigationItemsStateProvider.overrideWithValue(
        NavigationItemsState(
          value: [
            NavigationItem(
              glyph: AppGlyphs.dashboard,
              label: PageLabel.dashboard,
              builder: (_) => const HostView(profile: false),
            ),
            NavigationItem(
              glyph: AppGlyphs.profiles,
              label: PageLabel.profiles,
              builder: (_) => const HostView(profile: true),
            ),
          ],
        ),
      ),
    ],
  );
  globalState.container = container;
  runApp(
    UncontrolledProviderScope(
      container: container,
      child: PrismApp(
        navigatorKey: globalState.navigatorKey,
        debugShowCheckedModeBanner: false,
        locale: locale,
        localizationsDelegates: const [
          appLocalizationsDelegate,
          AppUiLocalizations.delegate,
          GlobalWidgetsLocalizations.delegate,
        ],
        supportedLocales: AppLocalizations.supportedLocales,
        builder: (_, child) => ThemeManager(child: child!),
        home: const HomePage(),
      ),
    ),
  );
}

class HostView extends StatefulWidget {
  const HostView({super.key, required this.profile});

  final bool profile;

  @override
  State<HostView> createState() => _HostViewState();
}

class _HostViewState extends State<HostView> {
  Future<Map<String, dynamic>> _read() async {
    final response = await fetchStatus().toDart.timeout(const Duration(seconds: 8));
    final status = jsonDecode(response.toDart) as Map<String, dynamic>;
    if (status['ready'] is! bool || status['running'] is! bool) {
      throw const FormatException('Invalid host status');
    }
    return status;
  }

  late Future<Map<String, dynamic>> status = _read();

  @override
  Widget build(BuildContext context) => FutureBuilder(
    future: status,
    builder: (context, snapshot) {
      final info = snapshot.data;
      final rows = widget.profile
          ? {
              '当前配置': info?['profile']?['name'] ?? '未选择',
              '策略组': info?['node']?['group'] ?? '—',
              '当前节点': info?['node']?['name'] ?? '—',
            }
          : {
              '代理状态': info?['ready'] == true
                  ? '已就绪'
                  : info?['running'] == true ? '未就绪' : '已停止',
              '运行模式': info?['mode'],
              '系统代理': info?['system_proxy'],
              'TUN': info?['tun'],
            };
      return ListView(
        padding: const EdgeInsets.all(24),
        children: [
          ListItem(
            title: Text(
              widget.profile ? '配置详情' : 'FlClash Host',
              style: const TextStyle(fontSize: 26, fontWeight: FontWeight.bold),
            ),
            subtitle: Text('Linux  ·  ${info?['version'] ?? '只读连接'}'),
          ),
          if (snapshot.hasError)
            const ListItem(title: Text('无法读取宿主状态'))
          else if (info == null)
            const ListItem(title: Text('正在连接…'))
          else
            for (final row in rows.entries)
              ListItem(title: Text(row.key), trailing: Text(row.value.toString())),
          ListItem(
            title: const Text('刷新状态'),
            onTap: snapshot.connectionState == ConnectionState.waiting
                ? null
                : () => setState(() => status = _read()),
          ),
        ],
      );
    },
  );
}

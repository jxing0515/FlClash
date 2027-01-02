import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:typed_data';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/api/frame_channel.dart';
import 'package:fl_clash/host/app_host.dart';
import 'package:fl_clash/l10n/l10n.dart';
import 'package:fl_clash/manager/core_manager.dart';
import 'package:fl_clash/manager/theme_manager.dart';
import 'package:fl_clash/pages/home.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/ui/ui.dart';
import 'package:fl_clash/views/navigation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:package_info_plus/package_info_plus.dart';

@JS('openHost')
external JSPromise<JSBoolean> openHost(JSFunction receive, JSFunction closed);
@JS('sendHost')
external void sendHost(JSString frame);
@JS('disconnect')
external void disconnect();

final class BrowserChannel implements FrameChannel {
  final _frames = StreamController<Uint8List>();

  Future<void> connect() async {
    await openHost(
      ((JSString data) => _frames.add(utf8.encode(data.toDart))).toJS,
      (() { unawaited(_frames.close()); }).toJS,
    ).toDart;
  }

  @override
  Stream<Uint8List> get frames => _frames.stream;

  @override
  void send(List<int> frame) => sendHost(utf8.decode(frame).toJS);

  @override
  Future<void> close() async => disconnect();
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  const locale = Locale('zh', 'CN');
  loadAppLocalizations(locale);
  navigationPort = navigation;
  const version = String.fromEnvironment('APP_VERSION');
  globalState
    ..appEnv = 'stable'
    ..packageInfo = PackageInfo(
      appName: 'FlClash', packageName: 'FlClash', version: version, buildNumber: '',
    );
  final channel = BrowserChannel();
  try {
    await channel.connect();
    host = AppHost(channel, version: version);
    await host.open().timeout(const Duration(seconds: 15));
  } catch (error) {
    disconnect();
    rethrow;
  }
  final container = ProviderContainer();
  globalState.container = container;
  final address = Uri.base.host;
  container.read(localIpProvider.notifier).value = isLocalNetworkHost(address)
      ? (address.contains(':') ? '[$address]' : address)
      : '';
  container.read(runClockProvider.notifier).follow();
  container.read(initProvider.notifier).value = true;
  container.listen(needUpdateGroupsProvider, (before, after) {
    if (before != after) {
      container.read(proxiesActionProvider.notifier).updateGroupsDebounce();
    }
  });
  runApp(
    UncontrolledProviderScope(
      container: container,
      child: Consumer(
        builder: (_, ref, child) => PrismApp(
          navigatorKey: globalState.navigatorKey,
          debugShowCheckedModeBanner: false,
          locale: getLocaleForString(
            ref.watch(appSettingProvider.select((state) => state.locale)),
          ),
          localizationsDelegates: const [
            appLocalizationsDelegate,
            AppUiLocalizations.delegate,
            GlobalWidgetsLocalizations.delegate,
          ],
          supportedLocales: AppLocalizations.supportedLocales,
          themeMode: ref.watch(themeSettingProvider).themeMode,
          theme: watchAppTheme(ref, Brightness.light),
          darkTheme: watchAppTheme(ref, Brightness.dark),
          builder: (_, view) => ThemeManager(child: CoreManager(child: view!)),
          home: child!,
        ),
        child: const HomePage(),
      ),
    ),
  );
}

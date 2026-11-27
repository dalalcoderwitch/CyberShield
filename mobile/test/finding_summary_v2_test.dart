import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mobile/models/scan_report.dart';
import 'package:mobile/screens/report_screen.dart';

Map<String, dynamic> finding(
  String id,
  String status, {
  bool confirmed = false,
}) =>
    {
      'check_id': id,
      'title': id,
      'status': status,
      'severity': 'info',
      'confidence': 'medium',
      'evidence': 'Sanitized test evidence',
      'explanation': 'Controlled test',
      'recommendation': 'Review result',
      'limitations': <String>[],
      if (confirmed) 'finding_type': 'vulnerability',
      if (confirmed) 'verification': 'confirmed',
    };

ScanReport makeReport(List<Map<String, dynamic>> findings) {
  const statuses = ['passed', 'warning', 'not_verified', 'error', 'skipped'];
  return ScanReport.fromJson({
    'scan_id': 'summary-test',
    'status': 'completed',
    'target_url': 'https://example.com',
    'scanned_at': '2026-11-27T10:00:00Z',
    'summary': {
      'total': findings.length,
      for (final status in statuses)
        status: findings.where((f) => f['status'] == status).length,
    },
    'findings': findings,
    'limitations': <String>[],
    'notice': 'Test only',
  });
}

Future<void> checkCard(
  WidgetTester tester,
  String title,
  String count,
) async {
  final label = find.text(title);
  expect(label, findsOneWidget);

  final card = find
      .ancestor(
        of: label,
        matching: find.byType(Container),
      )
      .first;

  expect(
    find.descendant(of: card, matching: find.text(count)),
    findsOneWidget,
  );
}

void main() {
  testWidgets('separates confirmed findings from warnings', (tester) async {
    final report = makeReport([
      finding('sensitive_file_exposure', 'warning', confirmed: true),
      finding('header_csp', 'warning'),
      finding('dnssec', 'not_verified'),
    ]);

    await tester.pumpWidget(
      MaterialApp(home: ReportScreen(report: report)),
    );
    await tester.pumpAndSettle();

    await checkCard(tester, 'ثغرات مؤكدة', '1');
    await checkCard(tester, 'تحذيرات', '1');
  });

  testWidgets('legacy warnings are not confirmed vulnerabilities',
      (tester) async {
    final report = makeReport([
      finding('header_csp', 'warning'),
    ]);

    await tester.pumpWidget(
      MaterialApp(home: ReportScreen(report: report)),
    );
    await tester.pumpAndSettle();

    await checkCard(tester, 'ثغرات مؤكدة', '0');
    await checkCard(tester, 'تحذيرات', '1');
  });
}

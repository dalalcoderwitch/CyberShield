import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mobile/models/scan_report.dart';
import 'package:mobile/screens/report_screen.dart';

ScanReport sampleReport(
  String status, {
  String? findingType,
  String? verification,
}) {
  final finding = <String, dynamic>{
    'check_id': 'sensitive_file_exposure',
    'title': 'Sensitive file exposure',
    'status': status,
    'severity': 'high',
    'confidence': 'high',
    'evidence': 'Sanitized test evidence',
    'explanation': 'Controlled test',
    'recommendation': 'Review file exposure',
    'limitations': <String>[],
  };

  if (findingType != null) {
    finding['finding_type'] = findingType;
  }
  if (verification != null) {
    finding['verification'] = verification;
  }

  final counts = <String, int>{
    'passed': 0,
    'warning': 0,
    'not_verified': 0,
    'error': 0,
    'skipped': 0,
  };
  counts[status] = 1;

  return ScanReport.fromJson({
    'scan_id': 'test-classification',
    'status': 'completed',
    'target_url': 'https://example.com',
    'scanned_at': '2026-11-27T10:00:00Z',
    'summary': {'total': 1, ...counts},
    'findings': [finding],
    'limitations': <String>[],
    'notice': 'Controlled test only',
  });
}

Future<void> expectStatusLabel(
  WidgetTester tester,
  ScanReport report,
  String label,
) async {
  await tester.pumpWidget(
    MaterialApp(home: ReportScreen(report: report)),
  );
  await tester.pumpAndSettle();

  final title = find.text('Sensitive file exposure');

  await tester.scrollUntilVisible(
    title,
    250,
    scrollable: find.byType(Scrollable).first,
  );

  await tester.pumpAndSettle();

  final card = find
      .ancestor(
        of: title,
        matching: find.byType(Container),
      )
      .first;

  expect(
    find.descendant(
      of: card,
      matching: find.text(label),
    ),
    findsOneWidget,
  );
}

void main() {
  testWidgets('confirmed vulnerability has its own label', (tester) async {
    await expectStatusLabel(
      tester,
      sampleReport(
        'warning',
        findingType: 'vulnerability',
        verification: 'confirmed',
      ),
      'ثغرة مؤكدة',
    );
  });

  testWidgets('legacy warning keeps original label', (tester) async {
    await expectStatusLabel(
      tester,
      sampleReport('warning'),
      'تحذير',
    );
  });

  testWidgets('unverified result remains unverified', (tester) async {
    await expectStatusLabel(
      tester,
      sampleReport('not_verified'),
      'غير متحقق',
    );
  });

  testWidgets('unconfirmed vulnerability cannot claim confirmation',
      (tester) async {
    await expectStatusLabel(
      tester,
      sampleReport(
        'warning',
        findingType: 'vulnerability',
        verification: 'potential',
      ),
      'تحذير',
    );
  });
}

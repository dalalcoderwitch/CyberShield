import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mobile/models/scan_report.dart';
import 'package:mobile/screens/report_screen.dart';

Map<String, dynamic> makeReport({
  List<Map<String, dynamic>> correlations = const [],
}) {
  return {
    'scan_id': 'correlation-test',
    'status': 'completed',
    'target_url': 'https://example.com',
    'scanned_at': '2026-12-05T12:00:00Z',
    'summary': {
      'total': 2,
      'passed': 0,
      'warning': 2,
      'not_verified': 0,
      'error': 0,
      'skipped': 0,
    },
    'findings': [
      {
        'check_id': 'cookie_secure',
        'title': 'Secure cookie',
        'status': 'warning',
        'severity': 'medium',
        'confidence': 'high',
        'limitations': <String>[],
      },
      {
        'check_id': 'cookie_httponly',
        'title': 'HttpOnly cookie',
        'status': 'warning',
        'severity': 'medium',
        'confidence': 'high',
        'limitations': <String>[],
      },
    ],
    'correlations': correlations,
    'correlation_rules_version': '2.0.0',
    'notice': 'تقييم أمني محدود.',
  };
}

Map<String, dynamic> cookieCorrelation() => {
      'correlation_id': 'cookie_defense_gaps',
      'contributing_check_ids': ['cookie_secure', 'cookie_httponly'],
      'severity': 'low',
      'confidence': 'low',
      'explanation': 'توجد فجوات ملاحظة في وسائل حماية ملفات الارتباط.',
      'recommendation': 'راجع إعدادات Secure و HttpOnly.',
      'rules_version': '2.0.0',
      'rule_version': '1',
      'limitations': [
        'لا يثبت هذا الارتباط وجود سلسلة استغلال.',
      ],
    };

void main() {
  testWidgets('displays security correlations without changing findings',
      (tester) async {
    final report = ScanReport.fromJson(
      makeReport(correlations: [cookieCorrelation()]),
    );

    await tester.pumpWidget(
      MaterialApp(home: ReportScreen(report: report)),
    );
    await tester.pumpAndSettle();

    expect(find.text('الارتباطات الأمنية'), findsOneWidget);
    expect(
      find.text('فجوات حماية ملفات تعريف الارتباط'),
      findsOneWidget,
    );
    expect(find.text('التفسير'), findsOneWidget);
    expect(find.text('التوصية'), findsOneWidget);
    expect(find.text('حدود الاستنتاج'), findsOneWidget);
    expect(find.text('cookie_secure'), findsNWidgets(2));
    expect(find.text('cookie_httponly'), findsNWidgets(2));
    expect(find.textContaining('2.0.0'), findsOneWidget);

    expect(report.findings.length, 2);
    expect(report.summary['total'], 2);
    expect(report.correlations.length, 1);
  });

  testWidgets('does not display an empty correlations section', (tester) async {
    final report = ScanReport.fromJson(makeReport());

    await tester.pumpWidget(
      MaterialApp(home: ReportScreen(report: report)),
    );
    await tester.pumpAndSettle();

    expect(find.text('الارتباطات الأمنية'), findsNothing);
    expect(report.correlations, isEmpty);
    expect(report.findings.length, 2);
  });
}

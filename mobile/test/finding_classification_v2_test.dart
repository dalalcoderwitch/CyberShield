import 'package:flutter_test/flutter_test.dart';
import 'package:mobile/models/finding.dart';

Map<String, dynamic> sampleFinding() => {
  'check_id': 'sensitive_file_exposure',
  'title': 'Sensitive file exposure',
  'status': 'warning',
  'severity': 'high',
  'confidence': 'high',
  'evidence': 'Sanitized evidence',
  'explanation': 'Controlled test',
  'recommendation': 'Restrict public access',
  'limitations': <String>[],
};

void main() {
  test('parses confirmed vulnerability from API', () {
    final json = sampleFinding()
      ..['finding_type'] = 'vulnerability'
      ..['verification'] = 'confirmed';

    final finding = Finding.fromJson(json);

    expect(finding.findingType, 'vulnerability');
    expect(finding.verification, 'confirmed');
    expect(finding.status, 'warning');
  });

  test('preserves classification during JSON round trip', () {
    final json = sampleFinding()
      ..['finding_type'] = 'vulnerability'
      ..['verification'] = 'confirmed';

    final restored = Finding.fromJson(
      Finding.fromJson(json).toJson(),
    );

    expect(restored.findingType, 'vulnerability');
    expect(restored.verification, 'confirmed');
  });

  test('legacy findings remain compatible', () {
    final finding = Finding.fromJson(sampleFinding());

    expect(finding.findingType, isNull);
    expect(finding.verification, isNull);
    expect(finding.toJson().containsKey('finding_type'), isFalse);
    expect(finding.toJson().containsKey('verification'), isFalse);
  });
}

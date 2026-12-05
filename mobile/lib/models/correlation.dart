class Correlation {
  final String correlationId;
  final List<String> contributingCheckIds;
  final String severity;
  final String confidence;
  final String explanation;
  final String recommendation;
  final String rulesVersion;
  final String ruleVersion;
  final List<String> limitations;

  const Correlation({
    required this.correlationId,
    this.contributingCheckIds = const [],
    required this.severity,
    required this.confidence,
    required this.explanation,
    required this.recommendation,
    this.rulesVersion = '',
    this.ruleVersion = '',
    this.limitations = const [],
  });

  factory Correlation.fromJson(Map<String, dynamic> json) {
    return Correlation(
      correlationId: _readString(json['correlation_id']),
      contributingCheckIds: _readStringList(json['contributing_check_ids']),
      severity: _readString(json['severity']),
      confidence: _readString(json['confidence']),
      explanation: _readString(json['explanation']),
      recommendation: _readString(json['recommendation']),
      rulesVersion: _readString(json['rules_version']),
      ruleVersion: _readString(json['rule_version']),
      limitations: _readStringList(json['limitations']),
    );
  }

  Map<String, dynamic> toJson() {
    return {
      'correlation_id': correlationId,
      'contributing_check_ids': contributingCheckIds,
      'severity': severity,
      'confidence': confidence,
      'explanation': explanation,
      'recommendation': recommendation,
      'rules_version': rulesVersion,
      'rule_version': ruleVersion,
      'limitations': limitations,
    };
  }

  static String _readString(Object? value) {
    if (value == null) return '';
    return value.toString();
  }

  static List<String> _readStringList(Object? value) {
    if (value is! List) return [];
    return value.whereType<String>().where((item) => item.isNotEmpty).toList();
  }
}

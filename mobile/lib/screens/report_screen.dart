import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:mobile/models/correlation.dart';
import 'package:mobile/models/finding.dart';
import 'package:mobile/models/scan_report.dart';

class ReportScreen extends StatefulWidget {
  final ScanReport report;

  const ReportScreen({super.key, required this.report});

  static const Color accent = Color(0xFF35C8FF);
  static const Color cardColor = Color(0xFF081A35);
  static const Color muted = Color(0xFFB7C9E4);

  @override
  State<ReportScreen> createState() => _ReportScreenState();
}

class _ReportScreenState extends State<ReportScreen> {
  static const Color accent = ReportScreen.accent;
  static const Color cardColor = ReportScreen.cardColor;
  static const Color muted = ReportScreen.muted;

  ScanReport get report => widget.report;

  late final Map<Finding, GlobalKey> _findingKeys;

  @override
  void initState() {
    super.initState();
    _findingKeys = {
      for (final finding in widget.report.findings) finding: GlobalKey(),
    };
  }

  void _scrollToFinding(Finding finding) {
    final targetContext = _findingKeys[finding]?.currentContext;
    if (targetContext == null) return;

    Scrollable.ensureVisible(
      targetContext,
      duration: const Duration(milliseconds: 550),
      curve: Curves.easeInOutCubic,
      alignment: 0.08,
    );
  }

  @override
  Widget build(BuildContext context) {
    return Directionality(
      textDirection: TextDirection.rtl,
      child: Scaffold(
        appBar: AppBar(
          title: const Text(
            'تقرير الفحص',
            style: TextStyle(fontWeight: FontWeight.bold),
          ),
          centerTitle: true,
        ),
        body: SafeArea(
          child: SingleChildScrollView(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  _buildHeader(),
                  const SizedBox(height: 22),
                  const Text(
                    'ملخص الفحص',
                    style: TextStyle(fontSize: 19, fontWeight: FontWeight.bold),
                  ),
                  const SizedBox(height: 12),
                  _buildSummary(),
                  if (report.correlations.isNotEmpty) ...[
                    const SizedBox(height: 24),
                    _buildCorrelationsSection(),
                  ],
                  const SizedBox(height: 24),
                  if (report.findings.isNotEmpty) ...[
                    _buildFindingIndex(),
                    const SizedBox(height: 18),
                  ],
                  const Text(
                    'تفاصيل نتائج الفحص',
                    style: TextStyle(fontSize: 19, fontWeight: FontWeight.bold),
                  ),
                  const SizedBox(height: 12),
                  if (report.findings.isEmpty)
                    _buildEmptyMessage()
                  else
                    ..._buildFindingSections(),
                  if (report.limitations.isNotEmpty) ...[
                    const SizedBox(height: 18),
                    _buildReportLimitations(),
                  ],
                  const SizedBox(height: 18),
                  _buildNotice(),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  // معلومات التقرير الأساسية
  Widget _buildHeader() {
    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: cardColor,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: const Color(0xFF29364C)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Row(
            children: [
              Icon(Icons.shield_outlined, color: accent, size: 32),
              SizedBox(width: 10),
              Expanded(
                child: Text(
                  'تقرير CyberShield الأمني',
                  style: TextStyle(fontSize: 19, fontWeight: FontWeight.bold),
                ),
              ),
            ],
          ),
          const SizedBox(height: 20),
          const Text(
            'الموقع الذي تم فحصه',
            style: TextStyle(color: muted, fontSize: 13),
          ),
          const SizedBox(height: 7),
          Directionality(
            textDirection: TextDirection.ltr,
            child: SelectableText(
              report.targetUrl,
              textAlign: TextAlign.left,
              style: const TextStyle(color: accent, fontSize: 15),
            ),
          ),
          const SizedBox(height: 16),
          _InfoRow(label: 'رقم الفحص', value: report.scanId),
          const SizedBox(height: 9),
          _InfoRow(label: 'تاريخ الفحص', value: _formatDate(report.scannedAt)),
          const SizedBox(height: 14),
          _StatusChip(
            label: _reportStatusLabel(report.status),
            color: _statusColor(report.status),
          ),
        ],
      ),
    );
  }

  // ملخص نتائج الفحوصات
  Widget _buildSummary() {
    final confirmedVulnerabilities = report.findings
        .where(
          (finding) =>
              finding.status == 'warning' &&
              finding.findingType == 'vulnerability' &&
              finding.verification == 'confirmed',
        )
        .length;

    final otherWarnings = report.findings
            .where(
              (finding) => finding.status == 'warning',
            )
            .length -
        confirmedVulnerabilities;

    return Wrap(
      spacing: 10,
      runSpacing: 10,
      children: [
        _SummaryCard(
          title: 'إجمالي الفحوصات',
          value: _summaryValue('total', report.findings.length),
          color: const Color(0xFF8FA7C9),
          icon: Icons.fact_check_outlined,
        ),
        _SummaryCard(
          title: 'اجتازت',
          value: _summaryValue('passed'),
          color: accent,
          icon: Icons.check_circle_outline,
        ),
        _SummaryCard(
          title: 'ثغرات مؤكدة',
          value: confirmedVulnerabilities,
          color: const Color(0xFFFF7373),
          icon: Icons.bug_report_outlined,
        ),
        _SummaryCard(
          title: 'تحذيرات',
          value: otherWarnings,
          color: const Color(0xFFFFC66D),
          icon: Icons.warning_amber_outlined,
        ),
        _SummaryCard(
          title: 'غير متحقق',
          value: _summaryValue('not_verified'),
          color: const Color(0xFF82B5F5),
          icon: Icons.help_outline,
        ),
        _SummaryCard(
          title: 'أخطاء',
          value: _summaryValue('error'),
          color: const Color(0xFFFF7373),
          icon: Icons.error_outline,
        ),
        _SummaryCard(
          title: 'تم تخطيها',
          value: _summaryValue('skipped'),
          color: muted,
          icon: Icons.skip_next_outlined,
        ),
      ],
    );
  }

  // الارتباطات الأمنية: سياق إضافي للنتائج وليس فحوصات جديدة.
  Widget _buildCorrelationsSection() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(
          'الارتباطات الأمنية',
          style: TextStyle(fontSize: 19, fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 6),
        Text(
          'سياق يجمع بين تحذيرات مستقلة، ولا يمثل ثغرات إضافية مؤكدة.',
          style: TextStyle(color: muted, fontSize: 13),
        ),
        if (report.correlationRulesVersion.isNotEmpty) ...[
          const SizedBox(height: 5),
          Text(
            'إصدار قواعد الارتباط: ${report.correlationRulesVersion}',
            style: TextStyle(color: muted, fontSize: 11),
          ),
        ],
        const SizedBox(height: 12),
        ...report.correlations.map(_buildCorrelationCard),
      ],
    );
  }

  Widget _buildCorrelationCard(Correlation correlation) {
    final color = _severityColor(correlation.severity);

    const titles = <String, String>{
      'cookie_defense_gaps': 'فجوات حماية ملفات تعريف الارتباط',
      'public_diagnostics': 'كشف معلومات الخادم والأخطاء',
      'tls_maintenance_gaps': 'مراجعة إعدادات TLS والشهادة',
      'transport_policy_gaps': 'مراجعة سياسات النقل الآمن',
      'public_resource_exposure': 'مراجعة الموارد العامة المكشوفة',
      'email_policy_review': 'مراجعة سياسات البريد الإلكتروني',
      'dom_cookie_review': 'مراجعة مؤشرات DOM وملفات الارتباط',
    };

    String levelLabel(String value) {
      switch (value.toLowerCase()) {
        case 'critical':
          return 'حرج';
        case 'high':
          return 'مرتفع';
        case 'medium':
          return 'متوسط';
        case 'low':
          return 'منخفض';
        case 'info':
          return 'معلوماتي';
        default:
          return value;
      }
    }

    return Container(
      width: double.infinity,
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: cardColor,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: color.withValues(alpha: 0.55)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            titles[correlation.correlationId] ?? correlation.correlationId,
            style: const TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.bold,
              color: Colors.white,
            ),
          ),
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              _CorrelationBadge(
                label: 'الخطورة: ${levelLabel(correlation.severity)}',
                color: color,
              ),
              _CorrelationBadge(
                label: 'الثقة: ${levelLabel(correlation.confidence)}',
                color: accent,
              ),
            ],
          ),
          const SizedBox(height: 12),
          const Text(
            'التفسير',
            style: TextStyle(fontWeight: FontWeight.bold, color: accent),
          ),
          const SizedBox(height: 5),
          Text(correlation.explanation),
          const SizedBox(height: 12),
          const Text(
            'التوصية',
            style: TextStyle(fontWeight: FontWeight.bold, color: accent),
          ),
          const SizedBox(height: 5),
          Text(correlation.recommendation),
          if (correlation.contributingCheckIds.isNotEmpty) ...[
            const SizedBox(height: 12),
            const Text(
              'الفحوصات المساهمة',
              style: TextStyle(fontWeight: FontWeight.bold, color: accent),
            ),
            const SizedBox(height: 7),
            Wrap(
              spacing: 7,
              runSpacing: 7,
              children: correlation.contributingCheckIds.map((id) {
                return Chip(
                  label: Text(
                    id,
                    textDirection: TextDirection.ltr,
                    style: const TextStyle(fontSize: 11),
                  ),
                  backgroundColor: accent.withValues(alpha: 0.10),
                  side: BorderSide(
                    color: accent.withValues(alpha: 0.25),
                  ),
                  visualDensity: VisualDensity.compact,
                );
              }).toList(),
            ),
          ],
          if (correlation.limitations.isNotEmpty) ...[
            const SizedBox(height: 12),
            const Text(
              'حدود الاستنتاج',
              style: TextStyle(fontWeight: FontWeight.bold, color: muted),
            ),
            const SizedBox(height: 5),
            ...correlation.limitations.map(
              (item) => Padding(
                padding: const EdgeInsets.only(bottom: 5),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text('•  '),
                    Expanded(child: Text(item)),
                  ],
                ),
              ),
            ),
          ],
          if (correlation.ruleVersion.isNotEmpty) ...[
            const SizedBox(height: 7),
            Text(
              'إصدار القاعدة: ${correlation.ruleVersion}',
              style: TextStyle(color: muted, fontSize: 11),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildFindingIndex() {
    return Container(
      padding: const EdgeInsets.all(15),
      decoration: BoxDecoration(
        color: cardColor,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: const Color(0xFF29364C)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'قائمة الفحوصات',
            style: TextStyle(
              fontSize: 17,
              fontWeight: FontWeight.bold,
            ),
          ),
          const SizedBox(height: 8),
          const Text(
            'اضغط على اسم الفحص للانتقال مباشرة إلى نتيجته',
            style: TextStyle(color: muted, fontSize: 12),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: report.findings.map((finding) {
              final color = _severityColor(finding.severity);

              return ActionChip(
                backgroundColor: color.withValues(alpha: 0.15),
                side: BorderSide(
                  color: color.withValues(alpha: 0.65),
                ),
                label: Text(
                  'انتقال: ${finding.title}',
                  style: const TextStyle(
                    color: Colors.white,
                    fontSize: 12,
                  ),
                ),
                tooltip: finding.checkId,
                onPressed: () => _scrollToFinding(finding),
              );
            }).toList(),
          ),
        ],
      ),
    );
  }

  // Display TLS and HTTP headers separately without changing Ahmad's cards.
  // Unknown and later-week checks always remain visible in another group.
  // Group only findings present in the API response; do not alter their status.
  // Preserve Ahmad's original finding cards and evidence/detail presentation.
  List<Widget> _buildFindingSections() {
    final tlsFindings = <Finding>[];
    final headerFindings = <Finding>[];
    final cookieFindings = <Finding>[];
    final accessFindings = <Finding>[];
    final disclosureFindings = <Finding>[];
    final otherFindings = <Finding>[];

    const cookieIds = <String>{
      'cookie_secure',
      'cookie_httponly',
      'cookie_samesite',
    };
    const accessIds = <String>{'cors_misconfiguration', 'open_redirect'};
    const disclosureIds = <String>{
      'sensitive_file_exposure',
      'source_maps_exposure',
      'directory_listing',
      'server_information_disclosure',
      'error_information_disclosure',
      'public_security_files',
    };

    for (final finding in report.findings) {
      final id = finding.checkId.trim().toLowerCase();
      if (_isTlsOrHttpsCheck(id)) {
        tlsFindings.add(finding);
      } else if (_isHeaderCheck(id)) {
        headerFindings.add(finding);
      } else if (cookieIds.contains(id)) {
        cookieFindings.add(finding);
      } else if (accessIds.contains(id)) {
        accessFindings.add(finding);
      } else if (disclosureIds.contains(id)) {
        disclosureFindings.add(finding);
      } else {
        // Week 4 and unknown checks must still be visible.
        otherFindings.add(finding);
      }
    }

    final sections = <Widget>[];

    void appendGroup(String title, List<Finding> findings) {
      if (findings.isEmpty) return;
      sections.add(
        Padding(
          padding: const EdgeInsets.only(top: 6, bottom: 12),
          child: Text(
            '$title (${findings.length})',
            style: const TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.bold,
              color: muted,
            ),
          ),
        ),
      );
      sections.addAll(findings.map(_buildFindingCard));
    }

    appendGroup('اتصال HTTPS وشهادات TLS', tlsFindings);
    appendGroup('ترويسات الأمان', headerFindings);
    appendGroup('Cookies', cookieFindings);
    appendGroup('Access', accessFindings);
    appendGroup('Disclosure', disclosureFindings);
    appendGroup('فحوصات أخرى', otherFindings);
    return sections;
  }

  bool _isTlsOrHttpsCheck(String id) {
    const checkIds = <String>{
      'https_connection',
      'http_to_https_redirect',
      'redirect_destination_safety',
    };
    return id.startsWith('tls_') || checkIds.contains(id);
  }

  bool _isHeaderCheck(String id) {
    const checkIds = <String>{
      'hsts',
      'strict_transport_security',
      'content_security_policy',
      'csp',
      'x_frame_options',
      'x_content_type_options',
      'referrer_policy',
      'permissions_policy',
    };
    return id.startsWith('header_') ||
        id.startsWith('security_header_') ||
        checkIds.contains(id);
  }

  // بطاقة نتيجة الفحص الواحدة
  Widget _buildFindingCard(Finding finding) {
    final color = _statusColor(finding.status);
    final severityColor = _severityColor(finding.severity);
    return Container(
      key: _findingKeys[finding],
      margin: const EdgeInsets.only(bottom: 13),
      padding: const EdgeInsets.all(17),
      decoration: BoxDecoration(
        color: severityColor.withValues(alpha: 0.16),
        borderRadius: BorderRadius.circular(17),
        border: Border.all(
          color: severityColor.withValues(alpha: 0.85),
          width: 1.5,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(
                child: Text(
                  finding.title,
                  style: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              _StatusChip(label: _findingStatusLabel(finding), color: color),
            ],
          ),
          const SizedBox(height: 9),
          Directionality(
            textDirection: TextDirection.ltr,
            child: Align(
              alignment: Alignment.centerLeft,
              child: Text(
                finding.checkId,
                style: const TextStyle(color: muted, fontSize: 12),
              ),
            ),
          ),
          const Divider(height: 24, color: Color(0xFF29364C)),
          _InfoRow(
            label: 'مستوى الخطورة',
            value: _severityLabel(finding.severity),
          ),
          const SizedBox(height: 9),
          _InfoRow(
            label: 'مستوى الثقة',
            value: _confidenceLabel(finding.confidence),
          ),
          if (finding.explanation.isNotEmpty) ...[
            const SizedBox(height: 16),
            const Text(
              'التوضيح',
              style: TextStyle(fontWeight: FontWeight.bold, color: accent),
            ),
            const SizedBox(height: 6),
            Text(
              finding.explanation,
              style: const TextStyle(color: muted, height: 1.7),
            ),
          ],
          if (finding.evidence != null) ...[
            const SizedBox(height: 16),
            const Text(
              'الأدلة والملاحظات',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 7),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: const Color(0xFF0B1120),
                borderRadius: BorderRadius.circular(10),
              ),
              child: SelectableText(
                _formatEvidence(finding.evidence),
                style: const TextStyle(color: muted, fontSize: 12, height: 1.6),
              ),
            ),
          ],
          if (finding.impact.isNotEmpty) ...[
            const SizedBox(height: 16),
            const Text(
              'الأثر المحتمل',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 6),
            Text(
              finding.impact,
              style: const TextStyle(color: muted, height: 1.7),
            ),
          ],
          if (finding.priority.isNotEmpty) ...[
            const SizedBox(height: 12),
            _InfoRow(label: 'أولوية المعالجة', value: finding.priority),
          ],
          if (finding.relations.isNotEmpty) ...[
            const SizedBox(height: 12),
            const Text(
              'النتائج المرتبطة',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 6),
            ...finding.relations.map(
              (item) => Padding(
                padding: const EdgeInsets.only(bottom: 4),
                child: Text(
                  '• $item',
                  style: const TextStyle(color: muted, height: 1.5),
                ),
              ),
            ),
          ],
          if (finding.recommendation.isNotEmpty) ...[
            const SizedBox(height: 16),
            const Text(
              'التوصية',
              style: TextStyle(fontWeight: FontWeight.bold, color: accent),
            ),
            const SizedBox(height: 6),
            Text(finding.recommendation, style: const TextStyle(height: 1.7)),
          ],
          if (finding.remediation.isNotEmpty) ...[
            const SizedBox(height: 16),
            const Text(
              'خطوات المعالجة',
              style: TextStyle(fontWeight: FontWeight.bold, color: accent),
            ),
            const SizedBox(height: 6),
            Text(finding.remediation, style: const TextStyle(height: 1.7)),
          ],
          if (finding.limitations.isNotEmpty) ...[
            const SizedBox(height: 16),
            const Text(
              'حدود الفحص',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 7),
            ...finding.limitations.map(
              (item) => Padding(
                padding: const EdgeInsets.only(bottom: 5),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Icon(Icons.info_outline, size: 17, color: muted),
                    const SizedBox(width: 7),
                    Expanded(
                      child: Text(
                        item,
                        style: const TextStyle(color: muted, height: 1.5),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }

  // رسالة عند عدم وجود نتائج
  Widget _buildEmptyMessage() {
    return Container(
      padding: const EdgeInsets.all(22),
      decoration: BoxDecoration(
        color: cardColor,
        borderRadius: BorderRadius.circular(16),
      ),
      child: const Text(
        'لا توجد نتائج فحص متاحة في هذا التقرير.',
        textAlign: TextAlign.center,
        style: TextStyle(color: muted),
      ),
    );
  }

  // حدود التقييم الأمني العامة القادمة من Flask
  Widget _buildReportLimitations() {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: const Color(0xFF332A19),
        borderRadius: BorderRadius.circular(15),
        border: Border.all(color: const Color(0xFF66502B)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'حدود التقييم الأمني',
            style: TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.bold,
              color: Color(0xFFFFD27A),
            ),
          ),
          const SizedBox(height: 12),
          ...report.limitations.map(
            (item) => Padding(
              padding: const EdgeInsets.only(bottom: 9),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Icon(
                    Icons.info_outline,
                    size: 17,
                    color: Color(0xFFFFD27A),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      item,
                      style: const TextStyle(
                        color: Color(0xFFFFE5B0),
                        height: 1.7,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  // التنبيه العام للتقرير
  Widget _buildNotice() {
    if (report.notice.isEmpty) {
      return const SizedBox.shrink();
    }

    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: const Color(0xFF332A19),
        borderRadius: BorderRadius.circular(15),
        border: Border.all(color: const Color(0xFF66502B)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Icon(Icons.info_outline, color: Color(0xFFFFD27A)),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              report.notice,
              style: const TextStyle(color: Color(0xFFFFE5B0), height: 1.7),
            ),
          ),
        ],
      ),
    );
  }

  // قراءة أرقام الملخص
  int _summaryValue(String key, [int fallback = 0]) {
    final value = report.summary[key];

    if (value is num) {
      return value.toInt();
    }

    return int.tryParse(value?.toString() ?? '') ?? fallback;
  }

  // تنسيق تاريخ الفحص
  String _formatDate(String value) {
    final date = DateTime.tryParse(value);

    if (date == null) {
      return value;
    }

    final local = date.toLocal();

    return '${local.year}-'
        '${local.month.toString().padLeft(2, '0')}-'
        '${local.day.toString().padLeft(2, '0')} '
        '${local.hour.toString().padLeft(2, '0')}:'
        '${local.minute.toString().padLeft(2, '0')}';
  }

  // تنسيق الأدلة
  String _formatEvidence(Object? evidence) {
    if (evidence is Map || evidence is List) {
      try {
        return const JsonEncoder.withIndent('  ').convert(evidence);
      } catch (_) {
        return evidence.toString();
      }
    }

    return evidence.toString();
  }

  // ترجمة حالة التقرير
  String _reportStatusLabel(String status) {
    switch (status) {
      case 'completed':
        return 'اكتمل الفحص';
      case 'running':
        return 'الفحص قيد التنفيذ';
      case 'failed':
        return 'تعذر إكمال الفحص';
      default:
        return status.isEmpty ? 'حالة غير محددة' : status;
    }
  }

  // ترجمة حالة الفحص مع تمييز الثغرات المؤكدة.
  String _findingStatusLabel(Finding finding) {
    if (finding.status == 'warning' &&
        finding.findingType == 'vulnerability' &&
        finding.verification == 'confirmed') {
      return 'ثغرة مؤكدة';
    }

    return _statusLabel(finding.status);
  }

  String _statusLabel(String status) {
    switch (status) {
      case 'passed':
        return 'اجتاز';
      case 'warning':
        return 'تحذير';
      case 'not_verified':
        return 'غير متحقق';
      case 'error':
        return 'خطأ';
      case 'skipped':
        return 'تم تخطيه';
      default:
        return status;
    }
  }

  // ترجمة مستوى الخطورة
  String _severityLabel(String severity) {
    switch (severity.toLowerCase()) {
      case 'critical':
        return 'حرج';
      case 'high':
        return 'مرتفع';
      case 'medium':
        return 'متوسط';
      case 'low':
        return 'منخفض';
      case 'info':
        return 'معلوماتي';
      default:
        return severity.isEmpty ? 'غير محدد' : severity;
    }
  }

  // ترجمة مستوى الثقة
  String _confidenceLabel(String confidence) {
    switch (confidence.toLowerCase()) {
      case 'high':
        return 'عالية';
      case 'medium':
        return 'متوسطة';
      case 'low':
        return 'منخفضة';
      default:
        return confidence.isEmpty ? 'غير محدد' : confidence;
    }
  }

  Color _severityColor(String severity) {
    switch (severity.trim().toLowerCase()) {
      case 'critical':
        return const Color(0xFFFF5C6C);
      case 'high':
        return const Color(0xFFFF9F43);
      case 'medium':
        return const Color(0xFFFFD166);
      case 'low':
        return const Color(0xFF39D98A);
      case 'info':
        return const Color(0xFF55B8FF);
      default:
        return muted;
    }
  }

  // تحديد لون الحالة
  Color _statusColor(String status) {
    switch (status) {
      case 'passed':
      case 'completed':
        return accent;
      case 'warning':
        return const Color(0xFFFFC66D);
      case 'not_verified':
      case 'running':
        return const Color(0xFF82B5F5);
      case 'error':
      case 'failed':
        return const Color(0xFFFF7373);
      case 'skipped':
      default:
        return muted;
    }
  }
}

// صف معلومات التقرير
class _InfoRow extends StatelessWidget {
  final String label;
  final String value;

  const _InfoRow({required this.label, required this.value});

  @override
  Widget build(BuildContext context) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SizedBox(
          width: 105,
          child: Text(
            label,
            style: const TextStyle(color: ReportScreen.muted, fontSize: 13),
          ),
        ),
        Expanded(
          child: Text(
            value.isEmpty ? 'غير متوفر' : value,
            style: const TextStyle(fontSize: 13),
          ),
        ),
      ],
    );
  }
}

// شارة حالة الفحص
class _StatusChip extends StatelessWidget {
  final String label;
  final Color color;

  const _StatusChip({required this.label, required this.color});

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(20),
      ),
      child: Text(
        label,
        style: TextStyle(
          color: color,
          fontSize: 12,
          fontWeight: FontWeight.bold,
        ),
      ),
    );
  }
}

// بطاقة ملخص واحدة
class _SummaryCard extends StatelessWidget {
  final String title;
  final int value;
  final Color color;
  final IconData icon;

  const _SummaryCard({
    required this.title,
    required this.value,
    required this.color,
    required this.icon,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      width: 145,
      padding: const EdgeInsets.all(13),
      decoration: BoxDecoration(
        color: ReportScreen.cardColor,
        borderRadius: BorderRadius.circular(15),
        border: Border.all(color: const Color(0xFF29364C)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, color: color, size: 23),
          const SizedBox(height: 12),
          Text(
            value.toString(),
            style: TextStyle(
              color: color,
              fontSize: 25,
              fontWeight: FontWeight.bold,
            ),
          ),
          const SizedBox(height: 5),
          Text(
            title,
            style: const TextStyle(color: ReportScreen.muted, fontSize: 12),
          ),
        ],
      ),
    );
  }
}

class _CorrelationBadge extends StatelessWidget {
  final String label;
  final Color color;

  const _CorrelationBadge({
    required this.label,
    required this.color,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.35)),
      ),
      child: Text(
        label,
        style: TextStyle(
          color: color,
          fontSize: 12,
          fontWeight: FontWeight.w600,
        ),
      ),
    );
  }
}

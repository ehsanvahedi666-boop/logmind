// English (LTR) and Persian (RTL) strings. Missing keys fall back to English, then the key.

const en = {
  'nav.dashboard': 'Dashboard', 'nav.workspace': 'Analysis workspace', 'nav.findings': 'Findings explorer', 'nav.rca': 'Root cause investigation',
  'nav.assistant': 'AI assistant', 'nav.history': 'History', 'nav.reports': 'Reports', 'nav.settings': 'Settings', 'nav.about': 'About & diagnostics',
  'c.open_files': 'Open files', 'c.open_folder': 'Open folder', 'c.paste': 'Paste text or code', 'c.analyze': 'Analyze', 'c.cancel': 'Cancel', 'c.close': 'Close',
  'c.copy': 'Copy', 'c.copied': 'Copied to clipboard', 'c.export': 'Export', 'c.save': 'Save', 'c.delete': 'Delete', 'c.search': 'Search', 'c.all': 'All',
  'c.loading': 'Loading…', 'c.retry': 'Retry', 'c.apply': 'Apply fix', 'c.reject': 'Reject', 'c.undo': 'Undo', 'c.verify': 'Re-verify', 'c.open': 'Open',
  'c.error': 'Something went wrong', 'c.no_analysis': 'No analysis loaded', 'c.no_analysis_hint': 'Open files, a folder, or paste text to start an analysis.',
  'c.go_dashboard': 'Go to dashboard', 'c.desktop_only': 'Available in the desktop app',
  'welcome.title': 'Find the real cause, not just the error.',
  'welcome.lead': 'LogMind analyzes code, logs and configuration on this computer, links symptoms to root causes, and proposes fixes you review before anything changes.',
  'welcome.p1t': 'Deterministic first', 'welcome.p1d': 'Real parsers for 15 languages and 10 data formats. Every finding carries evidence and an exact location.',
  'welcome.p2t': 'Root causes, not noise', 'welcome.p2d': 'Cascading errors are grouped into causal chains so you fix the first failure, not the 400 that followed.',
  'welcome.p3t': 'Private by default', 'welcome.p3d': 'Fully offline. Nothing leaves this machine unless you configure a remote AI provider and confirm each request.',
  'welcome.lang': 'Language', 'welcome.theme': 'Theme', 'welcome.start': 'Start using LogMind',
  'dash.title': 'Dashboard', 'dash.sub': 'Start a new analysis or continue a recent one.',
  'drop.title': 'Drop files or a project folder', 'drop.sub': 'Source code, logs, stack traces, JSON/YAML/TOML/XML/INI/CSV, .env, manifests, Markdown, DOCX/XLSX.',
  'drop.overlay': 'Drop to analyze', 'path.placeholder': 'Or type a file or folder path…', 'path.analyze': 'Analyze path',
  'recent': 'Recent analyses', 'recent.empty': 'No analyses yet. Your history stays on this computer.',
  'paste.title': 'Paste text or code', 'paste.name': 'Name', 'paste.type': 'Type', 'paste.auto': 'Detect automatically', 'paste.placeholder': 'Paste a log, stack trace, source file or configuration…',
  'progress.title': 'Analyzing', 'progress.collecting': 'Collecting files', 'progress.analyzing': 'Running analyzers', 'progress.correlating': 'Correlating across files',
  'progress.root-cause': 'Investigating root causes', 'progress.done': 'Done', 'progress.files': '{done} of {total} files',
  'ws.files': 'Files', 'ws.findings': 'Findings', 'ws.inspector': 'Inspector', 'ws.no_file': 'Select a file to view it', 'ws.no_finding': 'Select a finding to see its evidence, cause and fix.',
  'ws.binary': 'This file is binary or not displayable as text. It was identified but not decoded.', 'ws.changed': 'The file changed on disk since this analysis.',
  'ws.errors_only': 'Errors only', 'ws.truncated': 'File is very large; only the first 16 MB are shown.',
  'f.filter': 'Filter findings…', 'f.none': 'No findings match the current filters.', 'f.clean': 'No problems found in this input.',
  'f.sort.severity': 'Severity', 'f.sort.location': 'Location', 'f.sort.confidence': 'Confidence', 'f.col.title': 'Finding', 'f.col.location': 'Location', 'f.col.conf': 'Confidence', 'f.col.role': 'Role',
  'f.any_role': 'Any role', 'f.any_category': 'Any category', 'f.location': 'Location', 'f.rule': 'Rule', 'f.category': 'Category', 'f.confidence': 'Confidence',
  'f.severity': 'Severity', 'f.role': 'Role', 'f.status': 'Verification', 'f.source': 'Source', 'f.explanation': 'What is wrong', 'f.direct': 'Direct cause', 'f.root': 'Root cause',
  'f.impact': 'If left unresolved', 'f.fix': 'Recommended fix', 'f.verify': 'How to verify', 'f.evidence': 'Evidence', 'f.context': 'Code context', 'f.related': 'Related findings', 'f.id': 'Finding ID',
  'f.prev': 'Previous finding (K)', 'f.next': 'Next finding (J)', 'f.copy': 'Copy finding', 'f.jump': 'Show in source',
  'tab.details': 'Details', 'tab.evidence': 'Evidence', 'tab.rca': 'Root cause', 'tab.fix': 'Fix', 'tab.ai': 'Explain',
  'sev.critical': 'Critical', 'sev.high': 'High', 'sev.medium': 'Medium', 'sev.low': 'Low', 'sev.info': 'Info',
  'conf.verified': 'verified', 'conf.high': 'high', 'conf.medium': 'medium', 'conf.low': 'low',
  'role.root_cause': 'ROOT CAUSE', 'role.primary': 'PRIMARY', 'role.secondary': 'SECONDARY', 'role.symptom': 'SYMPTOM', 'role.independent': 'INDEPENDENT',
  'vs.not_verified': 'Not verified', 'vs.verified': 'Verified by parser/rule', 'vs.fix_verified': 'Fix applied and verified', 'vs.fix_failed': 'Fix applied — verification failed', 'vs.not_applicable': 'n/a',
  'src.parser': 'Parser', 'src.rule': 'Rule', 'src.correlation': 'Correlation', 'src.ai': 'AI hypothesis',
  'fix.none': 'No automatic fix is available for this finding. Follow the recommended fix above.', 'fix.review': 'Review fix', 'fix.preview_title': 'Fix review',
  'fix.side': 'Possible side effects', 'fix.verification': 'Pre-apply verification', 'fix.verify_pass': 'PASS — the finding disappears and no new findings are introduced.',
  'fix.verify_fail': 'FAIL — the patched file still has this finding or introduces new ones:', 'fix.apply_disk': 'Approve & apply to file', 'fix.copy_patched': 'Copy patched text',
  'fix.save_patched': 'Download patched file', 'fix.confirm_title': 'Apply this change?', 'fix.confirm_body': 'LogMind will back up the original file, write the change atomically and re-verify it. You can undo it from this panel.',
  'fix.applied': 'Fix applied and verified.', 'fix.applied_fail': 'Fix applied, but verification failed — consider undoing it.', 'fix.undone': 'Change undone — original file restored.', 'fix.rejected': 'Fix rejected. Nothing was changed.',
  'fix.pasted': 'This input was pasted, so there is no file on disk to change. Copy or download the patched text instead.', 'fix.history': 'Applied fixes', 'fix.description': 'Change',
  'diff.split': 'Split', 'diff.unified': 'Unified', 'diff.original': 'Original', 'diff.proposed': 'Proposed',
  'rca.title': 'Root cause investigation', 'rca.sub': 'Findings linked by evidence into causal chains. Each link states its reasoning and confidence.',
  'rca.empty': 'No causal chains were found. The findings in this analysis appear to be independent.', 'rca.conf': 'Chain confidence', 'rca.members': '{n} downstream findings',
  'rca.legend': 'Links from exact source positions are high confidence; links from the failure-signature knowledge base are hypotheses (medium/low).', 'rca.independent': 'Independent findings',
  'ai.title': 'AI assistant', 'ai.sub': 'Ask about the current analysis or a finding. Answers are hypotheses and never change files.',
  'ai.offline': 'Offline mode: answers are generated deterministically from LogMind’s own evidence. Configure a local (Ollama) or remote provider in Settings for model-based answers.',
  'ai.ask': 'Ask a question…', 'ai.send': 'Ask', 'ai.preview_title': 'Review what will be sent', 'ai.preview_body': 'This exact text (secrets masked) will be sent to:',
  'ai.confirm_send': 'Send', 'ai.hypothesis': 'AI hypothesis — not verified by LogMind', 'ai.deterministic': 'Deterministic explanation — no AI model used', 'ai.scope_finding': 'About the selected finding',
  'ai.scope_analysis': 'About the whole analysis', 'ai.consent_missing': 'Remote AI consent is off. Enable it in Settings before sending content to a remote provider.', 'ai.remote': 'REMOTE', 'ai.local': 'LOCAL',
  'ai.explain_default': 'Explain this problem, its root cause, and how to fix and verify it.',
  'hist.title': 'Analysis history', 'hist.sub': 'Stored locally in an SQLite database. Delete entries individually or purge everything.', 'hist.empty': 'No analyses in history.',
  'hist.col.title': 'Analysis', 'hist.col.date': 'Date', 'hist.col.files': 'Files', 'hist.col.findings': 'Findings', 'hist.col.max': 'Highest', 'hist.delete_q': 'Delete this analysis and its fix backups?',
  'hist.purge': 'Purge all history', 'hist.purge_q': 'This permanently deletes every analysis, stored source and fix backup. Type PURGE to confirm.', 'hist.purged': 'History purged.',
  'rep.title': 'Report viewer', 'rep.sub': 'Export a professional report of the current analysis. Secrets are masked and absolute paths are omitted.',
  'rep.format': 'Format', 'rep.ctx': 'Include code context', 'rep.info': 'Include informational findings', 'rep.save': 'Save report…', 'rep.saved': 'Report saved: {path}', 'rep.downloaded': 'Report downloaded.',
  'set.title': 'Settings', 'set.appearance': 'Appearance', 'set.theme': 'Theme', 'set.dark': 'Dark', 'set.light': 'Light', 'set.system': 'System', 'set.language': 'Language',
  'set.privacy': 'Privacy & data', 'set.store_ctx': 'Store code context and pasted text in history', 'set.store_ctx_hint': 'When off, history keeps findings but not the code excerpts or pasted input.',
  'set.retention': 'Delete analyses older than (days)', 'set.retention_hint': '0 keeps history until you delete it.', 'set.perf': 'Performance', 'set.threads': 'Analysis threads', 'set.threads_hint': 'Applied after restart. Lower values keep the UI responsive on slower CPUs.',
  'set.ai': 'AI provider', 'set.provider': 'Provider', 'set.p.offline': 'Offline (no model)', 'set.p.ollama': 'Ollama (local model)', 'set.p.openai_compatible': 'OpenAI-compatible endpoint', 'set.p.anthropic': 'Anthropic Claude',
  'set.base_url': 'Endpoint URL', 'set.model': 'Model', 'set.consent': 'I allow LogMind to send analysis content to this provider', 'set.consent_hint': 'Required for remote providers. Every request is still shown to you for confirmation before it is sent.',
  'set.key': 'API key', 'set.key_hint': 'Stored in the operating system credential store, never in LogMind’s database.', 'set.key_save': 'Store key', 'set.key_clear': 'Remove key', 'set.key_saved': 'API key stored securely.',
  'set.key_cleared': 'API key removed.', 'set.saved': 'Settings saved.', 'set.save': 'Save settings', 'set.local_hint': 'Small local models (1–3B) are recommended on 4 GB RAM; larger ones may be very slow.',
  'about.title': 'About & system diagnostics', 'about.version': 'Version', 'about.system': 'System', 'about.matrix': 'File support matrix', 'about.network': 'Network behaviour', 'about.telemetry': 'Telemetry',
  'about.data': 'Data directory', 'about.db': 'Database size', 'about.mem': 'Engine memory (RSS)', 'about.threads': 'CPU threads / analysis threads', 'about.mode': 'Runtime', 'about.cap': 'Capabilities', 'about.lim': 'Limitations',
  'about.ext': 'Extensions', 'about.format': 'Format', 'about.copy': 'Copy diagnostics',
  'st.ready': 'Engine ready', 'st.busy': 'Analyzing…', 'st.offline': 'Offline mode', 'st.local_ai': 'Local AI', 'st.remote_ai': 'Remote AI (consent required per request)', 'st.findings': '{n} findings', 'st.ms': '{ms} ms',
};

const fa = {
  'nav.dashboard': 'داشبورد', 'nav.workspace': 'میز کار تحلیل', 'nav.findings': 'کاوشگر یافته‌ها', 'nav.rca': 'بررسی علت ریشه‌ای',
  'nav.assistant': 'دستیار هوش مصنوعی', 'nav.history': 'تاریخچه', 'nav.reports': 'گزارش‌ها', 'nav.settings': 'تنظیمات', 'nav.about': 'درباره و عیب‌یابی سیستم',
  'c.open_files': 'باز کردن فایل‌ها', 'c.open_folder': 'باز کردن پوشه', 'c.paste': 'چسباندن متن یا کد', 'c.analyze': 'تحلیل', 'c.cancel': 'انصراف', 'c.close': 'بستن',
  'c.copy': 'کپی', 'c.copied': 'در حافظه کپی شد', 'c.export': 'خروجی', 'c.save': 'ذخیره', 'c.delete': 'حذف', 'c.search': 'جستجو', 'c.all': 'همه',
  'c.loading': 'در حال بارگذاری…', 'c.retry': 'تلاش دوباره', 'c.apply': 'اعمال اصلاح', 'c.reject': 'رد کردن', 'c.undo': 'بازگردانی', 'c.verify': 'بررسی مجدد', 'c.open': 'باز کردن',
  'c.error': 'خطایی رخ داد', 'c.no_analysis': 'هیچ تحلیلی بارگذاری نشده است', 'c.no_analysis_hint': 'برای شروع، فایل یا پوشه‌ای را باز کنید یا متنی را بچسبانید.',
  'c.go_dashboard': 'رفتن به داشبورد', 'c.desktop_only': 'فقط در نسخهٔ دسکتاپ',
  'welcome.title': 'علت واقعی را پیدا کنید، نه فقط خطا را.',
  'welcome.lead': 'لاگ‌مایند کد، لاگ و پیکربندی را روی همین رایانه تحلیل می‌کند، نشانه‌ها را به علت ریشه‌ای پیوند می‌دهد و اصلاحاتی پیشنهاد می‌کند که پیش از هر تغییری بازبینی می‌کنید.',
  'welcome.p1t': 'اول تحلیل قطعی', 'welcome.p1d': 'پارسرهای واقعی برای ۱۵ زبان و ۱۰ قالب داده. هر یافته شاهد و موقعیت دقیق دارد.',
  'welcome.p2t': 'علت ریشه‌ای، نه هیاهو', 'welcome.p2d': 'خطاهای زنجیره‌ای در قالب زنجیرهٔ علّی گروه‌بندی می‌شوند تا نخستین خرابی را اصلاح کنید، نه ۴۰۰ خطای پس از آن را.',
  'welcome.p3t': 'حریم خصوصی پیش‌فرض', 'welcome.p3d': 'کاملاً آفلاین. هیچ داده‌ای از این رایانه خارج نمی‌شود مگر ارائه‌دهندهٔ هوش مصنوعی راه دور را پیکربندی کنید و هر درخواست را تأیید کنید.',
  'welcome.lang': 'زبان', 'welcome.theme': 'پوسته', 'welcome.start': 'شروع کار با لاگ‌مایند',
  'dash.title': 'داشبورد', 'dash.sub': 'یک تحلیل تازه آغاز کنید یا تحلیل اخیر را ادامه دهید.',
  'drop.title': 'فایل‌ها یا پوشهٔ پروژه را اینجا رها کنید', 'drop.sub': 'کد منبع، لاگ، ردپای پشته، JSON/YAML/TOML/XML/INI/CSV، ‏‎.env‎، مانیفست‌ها، مارک‌داون، DOCX/XLSX.',
  'drop.overlay': 'برای تحلیل رها کنید', 'path.placeholder': 'یا مسیر فایل یا پوشه را بنویسید…', 'path.analyze': 'تحلیل مسیر',
  'recent': 'تحلیل‌های اخیر', 'recent.empty': 'هنوز تحلیلی انجام نشده است. تاریخچه روی همین رایانه می‌ماند.',
  'paste.title': 'چسباندن متن یا کد', 'paste.name': 'نام', 'paste.type': 'نوع', 'paste.auto': 'تشخیص خودکار', 'paste.placeholder': 'لاگ، ردپای پشته، فایل کد یا پیکربندی را اینجا بچسبانید…',
  'progress.title': 'در حال تحلیل', 'progress.collecting': 'گردآوری فایل‌ها', 'progress.analyzing': 'اجرای تحلیلگرها', 'progress.correlating': 'همبستگی میان فایل‌ها',
  'progress.root-cause': 'بررسی علت‌های ریشه‌ای', 'progress.done': 'پایان', 'progress.files': '{done} از {total} فایل',
  'ws.files': 'فایل‌ها', 'ws.findings': 'یافته‌ها', 'ws.inspector': 'بازرس', 'ws.no_file': 'برای مشاهده، یک فایل را انتخاب کنید', 'ws.no_finding': 'یک یافته را انتخاب کنید تا شواهد، علت و اصلاح آن را ببینید.',
  'ws.binary': 'این فایل دودویی است یا به‌صورت متن قابل نمایش نیست. شناسایی شد اما رمزگشایی نشد.', 'ws.changed': 'این فایل پس از تحلیل روی دیسک تغییر کرده است.',
  'ws.errors_only': 'فقط خطاها', 'ws.truncated': 'فایل بسیار بزرگ است؛ فقط ۱۶ مگابایت نخست نمایش داده می‌شود.',
  'f.filter': 'پالایش یافته‌ها…', 'f.none': 'هیچ یافته‌ای با پالایه‌های فعلی مطابقت ندارد.', 'f.clean': 'در این ورودی مشکلی یافت نشد.',
  'f.sort.severity': 'شدت', 'f.sort.location': 'موقعیت', 'f.sort.confidence': 'اطمینان', 'f.col.title': 'یافته', 'f.col.location': 'موقعیت', 'f.col.conf': 'اطمینان', 'f.col.role': 'نقش',
  'f.any_role': 'هر نقشی', 'f.any_category': 'هر دسته‌ای', 'f.location': 'موقعیت', 'f.rule': 'قاعده', 'f.category': 'دسته', 'f.confidence': 'اطمینان',
  'f.severity': 'شدت', 'f.role': 'نقش', 'f.status': 'وضعیت تأیید', 'f.source': 'منبع', 'f.explanation': 'چه چیزی نادرست است', 'f.direct': 'علت مستقیم', 'f.root': 'علت ریشه‌ای',
  'f.impact': 'اگر رفع نشود', 'f.fix': 'اصلاح پیشنهادی', 'f.verify': 'روش تأیید', 'f.evidence': 'شواهد', 'f.context': 'بافت کد', 'f.related': 'یافته‌های مرتبط', 'f.id': 'شناسهٔ یافته',
  'f.prev': 'یافتهٔ قبلی (K)', 'f.next': 'یافتهٔ بعدی (J)', 'f.copy': 'کپی یافته', 'f.jump': 'نمایش در کد',
  'tab.details': 'جزئیات', 'tab.evidence': 'شواهد', 'tab.rca': 'علت ریشه‌ای', 'tab.fix': 'اصلاح', 'tab.ai': 'توضیح',
  'sev.critical': 'بحرانی', 'sev.high': 'بالا', 'sev.medium': 'متوسط', 'sev.low': 'پایین', 'sev.info': 'اطلاعاتی',
  'conf.verified': 'تأییدشده', 'conf.high': 'بالا', 'conf.medium': 'متوسط', 'conf.low': 'پایین',
  'role.root_cause': 'علت ریشه‌ای', 'role.primary': 'اولیه', 'role.secondary': 'ثانویه', 'role.symptom': 'نشانه', 'role.independent': 'مستقل',
  'vs.not_verified': 'تأیید نشده', 'vs.verified': 'تأیید با پارسر/قاعده', 'vs.fix_verified': 'اصلاح اعمال و تأیید شد', 'vs.fix_failed': 'اصلاح اعمال شد — تأیید ناموفق', 'vs.not_applicable': '—',
  'src.parser': 'پارسر', 'src.rule': 'قاعده', 'src.correlation': 'همبستگی', 'src.ai': 'فرضیهٔ هوش مصنوعی',
  'fix.none': 'برای این یافته اصلاح خودکار وجود ندارد. اصلاح پیشنهادی بالا را دنبال کنید.', 'fix.review': 'بازبینی اصلاح', 'fix.preview_title': 'بازبینی اصلاح',
  'fix.side': 'اثرات جانبی احتمالی', 'fix.verification': 'تأیید پیش از اعمال', 'fix.verify_pass': 'موفق — یافته برطرف می‌شود و یافتهٔ تازه‌ای ایجاد نمی‌شود.',
  'fix.verify_fail': 'ناموفق — فایل اصلاح‌شده هنوز این یافته را دارد یا یافته‌های تازه ایجاد می‌کند:', 'fix.apply_disk': 'تأیید و اعمال روی فایل', 'fix.copy_patched': 'کپی متن اصلاح‌شده',
  'fix.save_patched': 'دریافت فایل اصلاح‌شده', 'fix.confirm_title': 'این تغییر اعمال شود؟', 'fix.confirm_body': 'لاگ‌مایند از فایل اصلی نسخهٔ پشتیبان می‌گیرد، تغییر را به‌صورت اتمی می‌نویسد و دوباره تأیید می‌کند. می‌توانید از همین بخش آن را بازگردانید.',
  'fix.applied': 'اصلاح اعمال و تأیید شد.', 'fix.applied_fail': 'اصلاح اعمال شد اما تأیید ناموفق بود — بازگردانی را در نظر بگیرید.', 'fix.undone': 'تغییر بازگردانده شد — فایل اصلی بازیابی شد.', 'fix.rejected': 'اصلاح رد شد. چیزی تغییر نکرد.',
  'fix.pasted': 'این ورودی چسبانده شده است و فایلی روی دیسک ندارد. متن اصلاح‌شده را کپی یا دریافت کنید.', 'fix.history': 'اصلاحات اعمال‌شده', 'fix.description': 'تغییر',
  'diff.split': 'دوستونه', 'diff.unified': 'یکپارچه', 'diff.original': 'اصلی', 'diff.proposed': 'پیشنهادی',
  'rca.title': 'بررسی علت ریشه‌ای', 'rca.sub': 'یافته‌هایی که با شواهد در زنجیره‌های علّی به هم پیوند خورده‌اند. هر پیوند استدلال و میزان اطمینان خود را بیان می‌کند.',
  'rca.empty': 'زنجیرهٔ علّی‌ای یافت نشد. یافته‌های این تحلیل مستقل به نظر می‌رسند.', 'rca.conf': 'اطمینان زنجیره', 'rca.members': '{n} یافتهٔ وابسته',
  'rca.legend': 'پیوندهای مبتنی بر موقعیت دقیق کد اطمینان بالا دارند؛ پیوندهای مبتنی بر پایگاه دانش الگوهای خرابی، فرضیه‌اند (متوسط/پایین).', 'rca.independent': 'یافته‌های مستقل',
  'ai.title': 'دستیار هوش مصنوعی', 'ai.sub': 'دربارهٔ تحلیل جاری یا یک یافته بپرسید. پاسخ‌ها فرضیه‌اند و هرگز فایلی را تغییر نمی‌دهند.',
  'ai.offline': 'حالت آفلاین: پاسخ‌ها به‌صورت قطعی از شواهد خود لاگ‌مایند ساخته می‌شوند. برای پاسخ مبتنی بر مدل، ارائه‌دهندهٔ محلی (Ollama) یا راه دور را در تنظیمات پیکربندی کنید.',
  'ai.ask': 'پرسش خود را بنویسید…', 'ai.send': 'بپرس', 'ai.preview_title': 'بازبینی آنچه ارسال می‌شود', 'ai.preview_body': 'دقیقاً همین متن (با پوشاندن اسرار) به مقصد زیر ارسال می‌شود:',
  'ai.confirm_send': 'ارسال', 'ai.hypothesis': 'فرضیهٔ هوش مصنوعی — تأییدنشده توسط لاگ‌مایند', 'ai.deterministic': 'توضیح قطعی — بدون استفاده از مدل هوش مصنوعی', 'ai.scope_finding': 'دربارهٔ یافتهٔ انتخاب‌شده',
  'ai.scope_analysis': 'دربارهٔ کل تحلیل', 'ai.consent_missing': 'رضایت هوش مصنوعی راه دور خاموش است. پیش از ارسال محتوا، آن را در تنظیمات فعال کنید.', 'ai.remote': 'راه دور', 'ai.local': 'محلی',
  'ai.explain_default': 'این مشکل، علت ریشه‌ای آن، و روش اصلاح و تأیید آن را توضیح بده.',
  'hist.title': 'تاریخچهٔ تحلیل‌ها', 'hist.sub': 'به‌صورت محلی در پایگاه دادهٔ SQLite ذخیره می‌شود. موارد را تک‌تک حذف کنید یا همه را پاک کنید.', 'hist.empty': 'تاریخچه خالی است.',
  'hist.col.title': 'تحلیل', 'hist.col.date': 'تاریخ', 'hist.col.files': 'فایل‌ها', 'hist.col.findings': 'یافته‌ها', 'hist.col.max': 'بیشترین شدت', 'hist.delete_q': 'این تحلیل و نسخه‌های پشتیبان اصلاحاتش حذف شود؟',
  'hist.purge': 'پاک کردن کل تاریخچه', 'hist.purge_q': 'این کار همهٔ تحلیل‌ها، منابع ذخیره‌شده و پشتیبان‌ها را برای همیشه حذف می‌کند. برای تأیید PURGE را بنویسید.', 'hist.purged': 'تاریخچه پاک شد.',
  'rep.title': 'نمایشگر گزارش', 'rep.sub': 'از تحلیل جاری گزارشی حرفه‌ای بگیرید. اسرار پوشانده و مسیرهای مطلق حذف می‌شوند.',
  'rep.format': 'قالب', 'rep.ctx': 'شامل بافت کد', 'rep.info': 'شامل یافته‌های اطلاعاتی', 'rep.save': 'ذخیرهٔ گزارش…', 'rep.saved': 'گزارش ذخیره شد: {path}', 'rep.downloaded': 'گزارش دریافت شد.',
  'set.title': 'تنظیمات', 'set.appearance': 'ظاهر', 'set.theme': 'پوسته', 'set.dark': 'تیره', 'set.light': 'روشن', 'set.system': 'سیستم', 'set.language': 'زبان',
  'set.privacy': 'حریم خصوصی و داده', 'set.store_ctx': 'ذخیرهٔ بافت کد و متن چسبانده‌شده در تاریخچه', 'set.store_ctx_hint': 'در حالت خاموش، تاریخچه یافته‌ها را نگه می‌دارد اما برش‌های کد و ورودی چسبانده‌شده را نه.',
  'set.retention': 'حذف تحلیل‌های قدیمی‌تر از (روز)', 'set.retention_hint': 'صفر یعنی تاریخچه تا زمانی که خودتان حذف کنید می‌ماند.', 'set.perf': 'کارایی', 'set.threads': 'رشته‌های تحلیل', 'set.threads_hint': 'پس از اجرای دوباره اعمال می‌شود. مقدار کمتر رابط را روی پردازنده‌های کندتر روان نگه می‌دارد.',
  'set.ai': 'ارائه‌دهندهٔ هوش مصنوعی', 'set.provider': 'ارائه‌دهنده', 'set.p.offline': 'آفلاین (بدون مدل)', 'set.p.ollama': 'Ollama (مدل محلی)', 'set.p.openai_compatible': 'نقطهٔ پایانی سازگار با OpenAI', 'set.p.anthropic': 'Anthropic Claude',
  'set.base_url': 'نشانی نقطهٔ پایانی', 'set.model': 'مدل', 'set.consent': 'اجازه می‌دهم لاگ‌مایند محتوای تحلیل را به این ارائه‌دهنده بفرستد', 'set.consent_hint': 'برای ارائه‌دهندگان راه دور الزامی است. هر درخواست باز هم پیش از ارسال برای تأیید به شما نشان داده می‌شود.',
  'set.key': 'کلید API', 'set.key_hint': 'در مخزن اعتبارنامهٔ سیستم‌عامل ذخیره می‌شود، نه در پایگاه دادهٔ لاگ‌مایند.', 'set.key_save': 'ذخیرهٔ کلید', 'set.key_clear': 'حذف کلید', 'set.key_saved': 'کلید API به‌صورت امن ذخیره شد.',
  'set.key_cleared': 'کلید API حذف شد.', 'set.saved': 'تنظیمات ذخیره شد.', 'set.save': 'ذخیرهٔ تنظیمات', 'set.local_hint': 'روی ۴ گیگابایت رم مدل‌های محلی کوچک (۱ تا ۳ میلیارد پارامتر) توصیه می‌شوند؛ مدل‌های بزرگ‌تر ممکن است بسیار کند باشند.',
  'about.title': 'درباره و عیب‌یابی سیستم', 'about.version': 'نسخه', 'about.system': 'سیستم', 'about.matrix': 'جدول پشتیبانی قالب‌ها', 'about.network': 'رفتار شبکه', 'about.telemetry': 'تله‌متری',
  'about.data': 'پوشهٔ داده', 'about.db': 'حجم پایگاه داده', 'about.mem': 'حافظهٔ موتور (RSS)', 'about.threads': 'رشته‌های پردازنده / رشته‌های تحلیل', 'about.mode': 'محیط اجرا', 'about.cap': 'قابلیت‌ها', 'about.lim': 'محدودیت‌ها',
  'about.ext': 'پسوندها', 'about.format': 'قالب', 'about.copy': 'کپی اطلاعات عیب‌یابی',
  'st.ready': 'موتور آماده است', 'st.busy': 'در حال تحلیل…', 'st.offline': 'حالت آفلاین', 'st.local_ai': 'هوش مصنوعی محلی', 'st.remote_ai': 'هوش مصنوعی راه دور (تأیید برای هر درخواست)', 'st.findings': '{n} یافته', 'st.ms': '{ms} میلی‌ثانیه',
};

const dicts = { en, fa };
let lang = 'en';

export function setLang(l) {
  lang = dicts[l] ? l : 'en';
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
}
export function getLang() { return lang; }

export function t(key, vars) {
  let s = dicts[lang][key] ?? en[key] ?? key;
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.replaceAll(`{${k}}`, String(v));
  return s;
}

const faDigits = '۰۱۲۳۴۵۶۷۸۹';
/** Locale-aware number formatting (Persian digits in fa). */
export function num(n) {
  const s = String(n);
  return lang === 'fa' ? s.replace(/\d/g, (d) => faDigits[d]) : s;
}

export function fmtDate(unix) {
  try { return new Date(unix * 1000).toLocaleString(lang === 'fa' ? 'fa-IR' : 'en-GB', { dateStyle: 'medium', timeStyle: 'short' }); }
  catch { return new Date(unix * 1000).toISOString(); }
}

export const _dicts = dicts;

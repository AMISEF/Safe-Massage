// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
//
// Persian (right to left) and English. Layout uses logical CSS properties,
// so switching the language only flips `dir` on <html>.

const strings = {
  en: {
    appName: 'Safe Massage',
    tagline: 'Messages only the two of you can read, protected against today’s computers and tomorrow’s quantum ones.',
    loading: 'Loading Safe Massage…',
    noWasm: 'This browser cannot run Safe Massage. Use a current version of Chrome, Edge, Firefox or Safari.',
    createAccount: 'Create an account',
    restore: 'Restore from a backup',
    haveBackup: 'Already have an account on another device? Restore its backup file here.',
    language: 'Language',
    next: 'Continue',
    back: 'Back',
    cancel: 'Cancel',
    save: 'Save',
    saved: 'Saved',
    close: 'Close',
    retry: 'Try again',
    copy: 'Copy',
    copied: 'Copied',

    passTitle: 'Choose a passphrase',
    passLead: 'It encrypts everything Safe Massage keeps on this device: your keys, your contacts, your messages. It never leaves the device and cannot be reset, so keep it somewhere safe.',
    passLabel: 'Passphrase',
    passHint: 'At least 10 characters. A few unrelated words work well.',
    passAgain: 'Type it again',
    passMismatch: 'The two passphrases are different.',
    passShort: 'Use at least 10 characters.',

    profileTitle: 'Your profile',
    profileLead: 'People find you by your username. Your name is what they see in their chat list.',
    displayName: 'Name',
    username: 'Username',
    usernameHint: '3–32 characters: a–z, 0–9 and _, starting with a letter.',
    usernameFree: 'Available',
    usernameTaken: 'Taken',
    invite: 'Invite code',
    inviteHint: 'This server only accepts new accounts with an invite code.',
    creating: 'Creating your keys…',
    createFinish: 'Create account',

    unlockTitle: 'Unlock Safe Massage',
    unlockLead: 'Enter the passphrase you chose on this device.',
    unlock: 'Unlock',
    unlocking: 'Unlocking…',
    wrongPass: 'That passphrase does not open this device’s data.',
    forgot: 'Forgot it? Reset this device',
    resetConfirm: 'This erases the account, contacts and messages stored in this browser. Without a backup they cannot be recovered. Erase everything?',

    restoreTitle: 'Restore from a backup',
    restoreLead: 'Choose the backup file you saved, then enter the passphrase it was made with.',
    backupFile: 'Backup file',
    badBackup: 'This is not a Safe Massage backup file.',
    notRegistered: 'This identity has no account on this server yet. Choose a username to create one.',

    chats: 'Chats',
    searchChats: 'Search chats and people',
    newChat: 'New chat',
    noChats: 'No conversations yet.',
    noChatsAction: 'Find someone by their username to start one.',
    pickChat: 'Choose a conversation',
    pickChatLead: 'Or share your username so people can write to you.',
    yourUsername: 'Your username',
    yourId: 'Your ID',
    findPeople: 'Find people',
    findLead: 'Search by username, or paste someone’s Safe Massage ID.',
    noResults: 'Nobody with that username.',
    searchMin: 'Type at least 3 characters.',
    message: 'Message',
    typeMessage: 'Write a message',
    send: 'Send',
    attach: 'Attach a file',
    online: 'online',
    typing: 'typing…',
    lastSeenUnknown: 'last seen recently',
    you: 'You',
    today: 'Today',
    yesterday: 'Yesterday',
    loadEarlier: 'Show earlier messages',
    notContact: 'is not in your contacts.',
    addContact: 'Add to contacts',
    block: 'Block',
    unblock: 'Unblock',
    blocked: 'You blocked this person. Their messages are discarded.',

    protPending: 'Setting up the secure session…',
    protReady: 'End-to-end encrypted · ML-KEM-768 + X25519',
    protVerified: 'Verified',
    protUnverified: 'Not verified',
    protRepair: 'Re-establishing the secure session…',
    sessionNote: 'Session {n}',
    msgQueued: 'Waiting for the secure session',
    msgSending: 'Sending',
    msgSent: 'Sent',
    msgDelivered: 'Delivered',
    msgRead: 'Read',
    msgFailed: 'Not sent. Tap to retry.',
    msgUndecryptable: 'A message from this person could not be decrypted, usually because one of you restored a backup. The session is being renewed; ask them to send it again.',
    sessionRenewed: 'The secure session was renewed.',

    details: 'Details',
    safetyTitle: 'Safety number',
    safetyLead: 'Compare these numbers with {name} in person or on a call. If they match on both screens, nobody is reading along: not even this server.',
    markVerified: 'Mark as verified',
    unmarkVerified: 'Remove verification',
    verifiedOn: 'Verified',
    sessionTitle: 'Secure session',
    sessionKex: 'Key exchange',
    sessionKexValue: 'ML-KEM-768 (Kyber) + X25519',
    sessionSig: 'Signatures',
    sessionSigValue: 'ML-DSA-65 (Dilithium3) + Ed25519',
    sessionCipher: 'Messages',
    sessionCipherValue: 'Double Ratchet, XChaCha20-Poly1305',
    sessionSince: 'Current session since',
    sessionCount: 'Sessions so far',
    sessionNone: 'Not established yet',
    rekeyNow: 'Renew session now',
    clearHistory: 'Clear history on this device',
    clearConfirm: 'Delete every message in this conversation from this device? The other person keeps theirs.',
    removeContact: 'Remove from contacts',
    peerId: 'Safe Massage ID',

    settings: 'Settings',
    profile: 'Profile',
    privacy: 'Privacy',
    security: 'Security',
    appearance: 'Appearance',
    about: 'About',
    readReceipts: 'Read receipts',
    readReceiptsHint: 'Let people see when you have read their messages.',
    typingIndicator: 'Typing indicator',
    typingHint: 'Show people when you are typing. The server relays this signal but never stores it.',
    sharePresence: 'Show when I’m online',
    sharePresenceHint: 'The server answers “online” for you only while this is on.',
    notifications: 'Notifications',
    notificationsHint: 'Shows who wrote, never what they wrote.',
    notificationsDenied: 'Notifications are blocked in this browser’s site settings.',
    newMessage: 'New message',
    theme: 'Theme',
    themeLight: 'Light',
    themeDark: 'Dark',
    themeSystem: 'Same as system',
    autoLock: 'Lock automatically',
    autoLockHint: 'After this long without activity, the passphrase is needed again.',
    minutes: '{n} minutes',
    never: 'Never',
    lockNow: 'Lock now',
    changePass: 'Change passphrase',
    changePassHint: 'Re-encrypts the key that protects this device’s data. Your messages stay where they are.',
    newPass: 'New passphrase',
    passChanged: 'Passphrase changed.',
    backup: 'Backup',
    backupHint: 'A file with your identity and contacts, encrypted with your passphrase. Messages are not included. Keep it offline.',
    backupDownload: 'Download backup',
    signOutOthers: 'Sign out everywhere else',
    signOutOthersHint: 'Invalidates every login token for your account except this one.',
    signedOutOthers: 'Other sessions were signed out.',
    deleteAccount: 'Delete account',
    deleteAccountHint: 'Deletes your account, username and waiting messages from the server, and erases this device. This cannot be undone.',
    deleteConfirm: 'Type your username to delete the account permanently.',
    aboutText: 'Safe Massage is an end-to-end encrypted messenger. Each conversation starts with a hybrid handshake: X25519 together with ML-KEM-768 (Kyber) for the shared secret, and Ed25519 together with ML-DSA-65 (Dilithium3) for signatures, so breaking it needs both a classical and a post-quantum attack. Messages then run on a Double Ratchet with XChaCha20-Poly1305, and the whole session is replaced by a fresh hybrid handshake every week. The server only relays ciphertext.',
    version: 'Version',
    protocol: 'Protocol',
    server: 'Server',
    tooLarge: 'Files can be at most {size}.',
    sendFailed: 'Could not send. It will be retried.',
    netOffline: 'Offline. Messages will be sent when the connection returns.',
    replacedTitle: 'Safe Massage is open in another tab',
    replacedLead: 'Only one tab can hold the secure sessions at a time.',
    useHere: 'Use here',
    attachmentExpired: 'This attachment is no longer on the server.',
    download: 'Download',
    error: 'Something went wrong.',
    usernameBad: 'That username is not allowed.',
    rateLimited: 'Too many attempts. Wait a moment and try again.',
    regClosed: 'This server is not accepting new accounts.',
    badInvite: 'That invite code is not valid.',
  },

  fa: {
    appName: 'Safe Massage',
    tagline: 'پیام‌هایی که فقط شما دو نفر می‌خوانید؛ محافظت‌شده در برابر رایانه‌های امروز و رایانه‌های کوانتومی فردا.',
    loading: 'در حال بارگذاری Safe Massage…',
    noWasm: 'این مرورگر نمی‌تواند Safe Massage را اجرا کند. از نسخهٔ به‌روز کروم، اج، فایرفاکس یا سافاری استفاده کنید.',
    createAccount: 'ساخت حساب',
    restore: 'بازیابی از نسخهٔ پشتیبان',
    haveBackup: 'روی دستگاه دیگری حساب دارید؟ فایل پشتیبان آن را این‌جا بازیابی کنید.',
    language: 'زبان',
    next: 'ادامه',
    back: 'بازگشت',
    cancel: 'انصراف',
    save: 'ذخیره',
    saved: 'ذخیره شد',
    close: 'بستن',
    retry: 'تلاش دوباره',
    copy: 'کپی',
    copied: 'کپی شد',

    passTitle: 'یک عبارت عبور انتخاب کنید',
    passLead: 'همهٔ چیزهایی که Safe Massage روی این دستگاه نگه می‌دارد با آن رمز می‌شود: کلیدها، مخاطبان و پیام‌ها. هرگز از دستگاه خارج نمی‌شود و بازنشانی ندارد؛ آن را جای امنی نگه دارید.',
    passLabel: 'عبارت عبور',
    passHint: 'دست‌کم ۱۰ نویسه. چند واژهٔ بی‌ربط گزینهٔ خوبی است.',
    passAgain: 'دوباره بنویسید',
    passMismatch: 'دو عبارت عبور یکسان نیستند.',
    passShort: 'دست‌کم ۱۰ نویسه بنویسید.',

    profileTitle: 'نمایهٔ شما',
    profileLead: 'دیگران با نام کاربری پیدایتان می‌کنند. نامتان چیزی است که در فهرست گفت‌وگوهایشان می‌بینند.',
    displayName: 'نام',
    username: 'نام کاربری',
    usernameHint: '۳ تا ۳۲ نویسه: a–z، ۰–۹ و _، با یک حرف شروع شود.',
    usernameFree: 'آزاد است',
    usernameTaken: 'گرفته شده',
    invite: 'کد دعوت',
    inviteHint: 'این سرور فقط با کد دعوت حساب تازه می‌پذیرد.',
    creating: 'در حال ساخت کلیدها…',
    createFinish: 'ساخت حساب',

    unlockTitle: 'باز کردن Safe Massage',
    unlockLead: 'عبارت عبوری را که روی این دستگاه انتخاب کردید وارد کنید.',
    unlock: 'باز کردن',
    unlocking: 'در حال باز کردن…',
    wrongPass: 'این عبارت عبور داده‌های این دستگاه را باز نمی‌کند.',
    forgot: 'فراموش کرده‌اید؟ بازنشانی این دستگاه',
    resetConfirm: 'حساب، مخاطبان و پیام‌های ذخیره‌شده در این مرورگر پاک می‌شوند و بدون نسخهٔ پشتیبان بازنمی‌گردند. همه پاک شود؟',

    restoreTitle: 'بازیابی از نسخهٔ پشتیبان',
    restoreLead: 'فایل پشتیبانی را که ذخیره کرده‌اید انتخاب کنید، سپس عبارت عبور آن را بنویسید.',
    backupFile: 'فایل پشتیبان',
    badBackup: 'این فایل پشتیبان Safe Massage نیست.',
    notRegistered: 'این هویت هنوز روی این سرور حساب ندارد. برای ساختن آن یک نام کاربری انتخاب کنید.',

    chats: 'گفت‌وگوها',
    searchChats: 'جست‌وجوی گفت‌وگوها و افراد',
    newChat: 'گفت‌وگوی تازه',
    noChats: 'هنوز گفت‌وگویی ندارید.',
    noChatsAction: 'برای شروع، کسی را با نام کاربری‌اش پیدا کنید.',
    pickChat: 'یک گفت‌وگو را انتخاب کنید',
    pickChatLead: 'یا نام کاربری‌تان را بفرستید تا دیگران به شما پیام دهند.',
    yourUsername: 'نام کاربری شما',
    yourId: 'شناسهٔ شما',
    findPeople: 'پیدا کردن افراد',
    findLead: 'با نام کاربری جست‌وجو کنید یا شناسهٔ Safe Massage کسی را بچسبانید.',
    noResults: 'کسی با این نام کاربری نیست.',
    searchMin: 'دست‌کم ۳ نویسه بنویسید.',
    message: 'پیام',
    typeMessage: 'پیامی بنویسید',
    send: 'فرستادن',
    attach: 'پیوست فایل',
    online: 'آنلاین',
    typing: 'در حال نوشتن…',
    lastSeenUnknown: 'به‌تازگی دیده شده',
    you: 'شما',
    today: 'امروز',
    yesterday: 'دیروز',
    loadEarlier: 'نمایش پیام‌های قدیمی‌تر',
    notContact: 'در مخاطبان شما نیست.',
    addContact: 'افزودن به مخاطبان',
    block: 'مسدود کردن',
    unblock: 'رفع مسدودی',
    blocked: 'این فرد را مسدود کرده‌اید. پیام‌هایش دور ریخته می‌شود.',

    protPending: 'در حال برقراری نشست امن…',
    protReady: 'رمزنگاری سرتاسری · ML-KEM-768 + X25519',
    protVerified: 'تأییدشده',
    protUnverified: 'تأییدنشده',
    protRepair: 'در حال برقراری دوبارهٔ نشست امن…',
    sessionNote: 'نشست {n}',
    msgQueued: 'در انتظار نشست امن',
    msgSending: 'در حال فرستادن',
    msgSent: 'فرستاده شد',
    msgDelivered: 'رسید',
    msgRead: 'خوانده شد',
    msgFailed: 'فرستاده نشد. برای تلاش دوباره بزنید.',
    msgUndecryptable: 'پیامی از این فرد رمزگشایی نشد؛ معمولاً چون یکی از شما نسخهٔ پشتیبان را بازیابی کرده است. نشست در حال نوسازی است؛ از او بخواهید دوباره بفرستد.',
    sessionRenewed: 'نشست امن نوسازی شد.',

    details: 'جزئیات',
    safetyTitle: 'عدد امنیتی',
    safetyLead: 'این اعداد را حضوری یا در تماس با {name} مقایسه کنید. اگر روی هر دو صفحه یکی باشند، هیچ‌کس، حتی این سرور، گفت‌وگو را نمی‌خواند.',
    markVerified: 'علامت‌گذاری به‌عنوان تأییدشده',
    unmarkVerified: 'برداشتن تأیید',
    verifiedOn: 'تأییدشده',
    sessionTitle: 'نشست امن',
    sessionKex: 'تبادل کلید',
    sessionKexValue: 'ML-KEM-768 (Kyber) + X25519',
    sessionSig: 'امضا',
    sessionSigValue: 'ML-DSA-65 (Dilithium3) + Ed25519',
    sessionCipher: 'پیام‌ها',
    sessionCipherValue: 'Double Ratchet، XChaCha20-Poly1305',
    sessionSince: 'نشست کنونی از',
    sessionCount: 'شمار نشست‌ها',
    sessionNone: 'هنوز برقرار نشده',
    rekeyNow: 'نوسازی نشست',
    clearHistory: 'پاک کردن تاریخچه روی این دستگاه',
    clearConfirm: 'همهٔ پیام‌های این گفت‌وگو از این دستگاه پاک شود؟ پیام‌های طرف مقابل سر جایشان می‌مانند.',
    removeContact: 'حذف از مخاطبان',
    peerId: 'شناسهٔ Safe Massage',

    settings: 'تنظیمات',
    profile: 'نمایه',
    privacy: 'حریم خصوصی',
    security: 'امنیت',
    appearance: 'ظاهر',
    about: 'درباره',
    readReceipts: 'رسید خواندن',
    readReceiptsHint: 'دیگران ببینند چه وقت پیامشان را خوانده‌اید.',
    typingIndicator: 'نشانگر نوشتن',
    typingHint: 'دیگران ببینند در حال نوشتن هستید. سرور این نشانه را جابه‌جا می‌کند اما هرگز ذخیره نمی‌کند.',
    sharePresence: 'نمایش آنلاین بودن من',
    sharePresenceHint: 'سرور فقط وقتی این روشن است شما را «آنلاین» نشان می‌دهد.',
    notifications: 'اعلان‌ها',
    notificationsHint: 'فقط نشان می‌دهد چه کسی نوشته، نه آن‌چه نوشته است.',
    notificationsDenied: 'اعلان‌ها در تنظیمات سایتِ این مرورگر مسدود شده‌اند.',
    newMessage: 'پیام تازه',
    theme: 'پوسته',
    themeLight: 'روشن',
    themeDark: 'تیره',
    themeSystem: 'مانند سیستم',
    autoLock: 'قفل خودکار',
    autoLockHint: 'پس از این مدت بی‌کاری، دوباره عبارت عبور لازم است.',
    minutes: '{n} دقیقه',
    never: 'هرگز',
    lockNow: 'قفل کردن',
    changePass: 'تغییر عبارت عبور',
    changePassHint: 'کلیدی که داده‌های این دستگاه را محافظت می‌کند دوباره رمز می‌شود. پیام‌ها دست نمی‌خورند.',
    newPass: 'عبارت عبور تازه',
    passChanged: 'عبارت عبور تغییر کرد.',
    backup: 'نسخهٔ پشتیبان',
    backupHint: 'فایلی با هویت و مخاطبان شما که با عبارت عبورتان رمز شده است. پیام‌ها در آن نیستند. آن را آفلاین نگه دارید.',
    backupDownload: 'دریافت نسخهٔ پشتیبان',
    signOutOthers: 'خروج از همهٔ جاهای دیگر',
    signOutOthersHint: 'همهٔ توکن‌های ورود حساب شما، جز همین یکی، باطل می‌شوند.',
    signedOutOthers: 'نشست‌های دیگر خارج شدند.',
    deleteAccount: 'حذف حساب',
    deleteAccountHint: 'حساب، نام کاربری و پیام‌های در انتظار شما از سرور حذف و این دستگاه پاک می‌شود. بازگشت‌پذیر نیست.',
    deleteConfirm: 'برای حذف همیشگی حساب، نام کاربری‌تان را بنویسید.',
    aboutText: 'Safe Massage یک پیام‌رسان با رمزنگاری سرتاسری است. هر گفت‌وگو با یک دست‌دهی ترکیبی آغاز می‌شود: X25519 همراه با ML-KEM-768 (کایبر) برای راز مشترک و Ed25519 همراه با ML-DSA-65 (دیلیتیوم۳) برای امضا؛ پس شکستن آن هم به حملهٔ کلاسیک نیاز دارد و هم به حملهٔ پساکوانتومی. سپس پیام‌ها روی Double Ratchet با XChaCha20-Poly1305 رد و بدل می‌شوند و کل نشست هر هفته با یک دست‌دهی ترکیبی تازه جایگزین می‌شود. سرور فقط متن رمزشده را جابه‌جا می‌کند.',
    version: 'نسخه',
    protocol: 'پروتکل',
    server: 'سرور',
    tooLarge: 'حجم فایل حداکثر {size} است.',
    sendFailed: 'فرستاده نشد. دوباره تلاش می‌شود.',
    netOffline: 'آفلاین هستید. پیام‌ها با برگشتن اتصال فرستاده می‌شوند.',
    replacedTitle: 'Safe Massage در زبانهٔ دیگری باز است',
    replacedLead: 'در هر لحظه فقط یک زبانه می‌تواند نشست‌های امن را در دست داشته باشد.',
    useHere: 'استفاده در این‌جا',
    attachmentExpired: 'این پیوست دیگر روی سرور نیست.',
    download: 'دریافت',
    error: 'مشکلی پیش آمد.',
    usernameBad: 'این نام کاربری مجاز نیست.',
    rateLimited: 'تلاش‌ها زیاد بود. کمی صبر کنید و دوباره امتحان کنید.',
    regClosed: 'این سرور حساب تازه نمی‌پذیرد.',
    badInvite: 'این کد دعوت معتبر نیست.',
  },
};

let lang = 'en';

export function detectLang() {
  const saved = localStorage.getItem('sm.lang');
  if (saved === 'fa' || saved === 'en') return saved;
  return (navigator.language || '').toLowerCase().startsWith('fa') ? 'fa' : 'en';
}

export function setLang(l) {
  lang = l === 'fa' ? 'fa' : 'en';
  localStorage.setItem('sm.lang', lang);
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
  document.title = strings[lang].appName;
}

export const getLang = () => lang;

export function t(key, vars) {
  let s = strings[lang][key] ?? strings.en[key] ?? key;
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.replaceAll('{' + k + '}', v);
  return s;
}

const locale = () => (lang === 'fa' ? 'fa-IR' : 'en-GB');

export function fmtNumber(n) {
  return new Intl.NumberFormat(locale()).format(n);
}

export function fmtTime(ts) {
  return new Intl.DateTimeFormat(locale(), { hour: '2-digit', minute: '2-digit' }).format(ts);
}

function sameDay(a, b) {
  return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
}

/** Chat list time: the time today, "Yesterday", the weekday this week, else the date. */
export function fmtListTime(ts) {
  const d = new Date(ts);
  const now = new Date();
  if (sameDay(d, now)) return fmtTime(ts);
  const y = new Date(now); y.setDate(now.getDate() - 1);
  if (sameDay(d, y)) return t('yesterday');
  if (now - d < 6 * 864e5) return new Intl.DateTimeFormat(locale(), { weekday: 'short' }).format(d);
  return new Intl.DateTimeFormat(locale(), { day: 'numeric', month: 'short' }).format(d);
}

/** Day separator in a conversation. */
export function fmtDay(ts) {
  const d = new Date(ts);
  const now = new Date();
  if (sameDay(d, now)) return t('today');
  const y = new Date(now); y.setDate(now.getDate() - 1);
  if (sameDay(d, y)) return t('yesterday');
  return new Intl.DateTimeFormat(locale(), { weekday: 'long', day: 'numeric', month: 'long', year: d.getFullYear() === now.getFullYear() ? undefined : 'numeric' }).format(d);
}

export function fmtDateTime(ts) {
  return new Intl.DateTimeFormat(locale(), { dateStyle: 'medium', timeStyle: 'short' }).format(ts);
}

export function errorText(e) {
  const map = {
    wrong_passphrase: 'wrongPass', network: 'netOffline', rate_limited: 'rateLimited',
    registration_closed: 'regClosed', bad_invite: 'badInvite', username_taken: 'usernameTaken',
    bad_username: 'usernameBad',
  };
  const key = map[e?.code];
  return key ? t(key) : (e?.message && e.status >= 400 && e.status < 500 ? e.message : t('error'));
}

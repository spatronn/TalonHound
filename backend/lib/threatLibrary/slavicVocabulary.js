/**
 * Ukrainian / Russian publisher vocabulary for section scope and row stance.
 *
 * JavaScript `\b` only knows ASCII letters, so these words cannot simply join
 * the English alternations ("\bфайли\b" never matches). Headings and group
 * labels are matched as a WHOLE line, which keeps prose that merely mentions
 * indicators ("Індикатори свідчать про …") narrative.
 */

const CLASS_ADJ =
  '(?:мережеві|мережні|файлові|хостові|технічні|додаткові|основні|сетевые|файловые|хостовые|технические|дополнительные|основные)';
const TAIL_NOTE = '(?:\\s*\\([^()]{1,40}\\))?\\s*[:：]?';

/** "Індикатори кіберзагроз", "Мережеві індикатори компрометації:", "Индикаторы компрометации (IOC)". */
const IOC_HEADING_RE = new RegExp(
  `^(?:${CLASS_ADJ}\\s+)?(?:індикатори|индикаторы)` +
    '(?:\\s+(?:кіберзагроз|кіберзагрози|кібератаки?|кібератак|загроз|компрометації|киберугроз|кибератаки?|угроз|компрометации))?' +
    `${TAIL_NOTE}$`,
  'i'
);

/** Label of one group of an inventory: "Файли:", "Мережеві:", "Хостові:", "Домены". */
const GROUP_LABEL_RE = new RegExp(
  '^(?:файли|файлові|мережеві|мережні|хостові|домени|доменні\\s+імена|хеші|хеш-суми|ip-адреси|url-адреси|посилання|' +
    'файлы|файловые|сетевые|хостовые|домены|доменные\\s+имена|хеши|хэши|хеш-суммы|ip-адреса|url-адреса|ссылки)' +
    `${TAIL_NOTE}$`,
  'i'
);

/** The publisher calls the value a legitimate resource / service / program. */
const LEGITIMATE_RE =
  /(?:легітимн|легитимн)[а-яіїєґё]*\s+(?:[а-яіїєґё-]+\s+)?(?:веб-?)?(?:ресурс|сервіс|сервис|сайт|служб|програм|файл|компонент|утиліт|утилит|домен|інфраструктур|инфраструктур|платформ)/i;
/** Malice or masquerade cues that cancel a legitimate reading of the same window. */
const LEGITIMATE_NEGATION_RE =
  /шкідлив|зловмисн|вредонос|злоумышл|маску|маскир|підробл|поддел|фейк|фішинг|фишинг|скомпрометован|скомпрометирован|імітац|имитац|вигляд(?:ом|і)\s|под\s+видом/i;

export function isSlavicIocHeading(text) {
  const t = String(text || '').trim();
  return t.length > 0 && t.length <= 90 && IOC_HEADING_RE.test(t);
}

export function isSlavicGroupLabel(text) {
  const t = String(text || '').trim();
  return t.length > 0 && t.length <= 60 && GROUP_LABEL_RE.test(t);
}

export function slavicBenignStance(window) {
  const t = String(window || '');
  return LEGITIMATE_RE.test(t) && !LEGITIMATE_NEGATION_RE.test(t);
}

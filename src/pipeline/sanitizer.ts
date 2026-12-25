import sanitizeHtml from 'sanitize-html';

export interface SanitizeHtmlResult {
  readonly html: string;
  readonly hasRemoteContent: boolean;
}

const REMOTE_URL_PATTERN = /^(?:https?:|\/\/)/i;
const CSS_REMOTE_URL_PATTERN = /url\s*\(\s*['"]?\s*(?:https?:|\/\/)/i;
const SAFE_DATA_IMAGE_PATTERN = /^data:image\/(?:png|jpe?g|gif|webp);base64,[A-Za-z0-9+/=\s]+$/i;
const TRACKING_URL_PATTERN = /(?:^|\/\/)tracker\.|\/(?:pixel|track|tracking|open|beacon)(?:[./?]|$)/i;

function isLikelyTrackingPixel(src: string, width?: string, height?: string): boolean {
  const w = width ? Number.parseInt(width, 10) : Number.NaN;
  const h = height ? Number.parseInt(height, 10) : Number.NaN;
  if ((!Number.isNaN(w) && w > 0 && w <= 2) || (!Number.isNaN(h) && h > 0 && h <= 2)) {
    return true;
  }
  return TRACKING_URL_PATTERN.test(src);
}

const ALLOWED_TAGS: readonly string[] = [
  'a',
  'abbr',
  'b',
  'blockquote',
  'br',
  'caption',
  'center',
  'code',
  'col',
  'colgroup',
  'dd',
  'del',
  'div',
  'dl',
  'dt',
  'em',
  'font',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'hr',
  'i',
  'img',
  'ins',
  'li',
  'mark',
  'ol',
  'p',
  'pre',
  'q',
  's',
  'small',
  'span',
  'strong',
  'sub',
  'sup',
  'table',
  'tbody',
  'td',
  'tfoot',
  'th',
  'thead',
  'tr',
  'u',
  'ul',
];

const SAFE_COLOR_VALUE = [
  /^#[0-9a-f]{3,8}$/i,
  /^rgba?\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}(?:\s*,\s*(?:0|1|0?\.\d+))?\s*\)$/i,
  /^(?:transparent|inherit|currentcolor|white|black|gray|grey|red|green|blue|yellow|orange|purple|pink|navy|teal|silver|maroon|olive|lime|aqua|fuchsia)$/i,
];
const SAFE_LENGTH_VALUE = [
  /^(?:0|auto|inherit|initial|-?\d+(?:\.\d+)?(?:px|em|rem|%|pt))(?:\s+(?:0|auto|inherit|initial|-?\d+(?:\.\d+)?(?:px|em|rem|%|pt))){0,3}$/i,
];
const SAFE_BORDER_VALUE = [
  /^(?:none|0|\d+(?:\.\d+)?(?:px|pt|em)\s+(?:solid|dashed|dotted|double|none)(?:\s+(?:#[0-9a-f]{3,8}|rgba?\([^)]+\)|[a-z]+))?)$/i,
];

const DISCARD_CONTENT_TAGS: readonly string[] = [
  'script',
  'style',
  'iframe',
  'object',
  'embed',
  'form',
  'noscript',
  'template',
  'svg',
  'math',
];

export function sanitizeEmailHtml(rawHtml: string): SanitizeHtmlResult {
  if (!rawHtml.trim()) {
    return { html: '', hasRemoteContent: false };
  }

  let hasRemoteContent = false;

  // Detect remote CSS/link/media references before sanitize-html strips disallowed tags
  if (
    /<link\b[^>]*\bhref\s*=\s*['"]?\s*(?:https?:|\/\/)/i.test(rawHtml) ||
    CSS_REMOTE_URL_PATTERN.test(rawHtml) ||
    /<(?:video|audio|source|iframe|embed|object)\b[^>]*\bsrc\s*=\s*['"]?\s*(?:https?:|\/\/)/i.test(
      rawHtml,
    ) ||
    /\bbackground\s*=\s*['"]?\s*(?:https?:|\/\/)/i.test(rawHtml)
  ) {
    hasRemoteContent = true;
  }

  const sanitized = sanitizeHtml(rawHtml, {
    allowedTags: [...ALLOWED_TAGS],
    nonTextTags: [...DISCARD_CONTENT_TAGS],
    allowedAttributes: {
      a: ['href', 'title', 'target', 'rel', 'style'],
      img: ['src', 'data-remote-src', 'alt', 'title', 'width', 'height', 'align', 'border', 'style'],
      td: ['colspan', 'rowspan', 'align', 'valign', 'width', 'height', 'bgcolor', 'style'],
      th: ['colspan', 'rowspan', 'align', 'valign', 'width', 'height', 'bgcolor', 'style'],
      tr: ['align', 'valign', 'bgcolor', 'style'],
      table: ['align', 'width', 'height', 'bgcolor', 'border', 'cellpadding', 'cellspacing', 'role', 'style'],
      font: ['color', 'face', 'size', 'style'],
      '*': ['dir', 'lang', 'align', 'style'],
    },
    allowedStyles: {
      '*': {
        color: SAFE_COLOR_VALUE,
        'background-color': SAFE_COLOR_VALUE,
        background: SAFE_COLOR_VALUE,
        'font-family': [/^[a-z0-9\s,'"-]+$/i],
        'font-size': [/^\d+(?:\.\d+)?(?:px|em|rem|%|pt)$/i],
        'font-weight': [/^(?:normal|bold|bolder|lighter|[1-9]00)$/i],
        'font-style': [/^(?:normal|italic|oblique)$/i],
        'line-height': [/^(?:normal|\d+(?:\.\d+)?(?:px|em|rem|%|pt)?)$/i],
        'letter-spacing': [/^(?:normal|-?\d+(?:\.\d+)?(?:px|em|rem))$/i],
        'text-align': [/^(?:left|right|center|justify|start|end)$/i],
        'text-decoration': [/^(?:none|underline|line-through|overline)$/i],
        'text-transform': [/^(?:none|uppercase|lowercase|capitalize)$/i],
        'vertical-align': [/^(?:top|middle|bottom|baseline|text-top|text-bottom)$/i],
        'white-space': [/^(?:normal|nowrap|pre|pre-wrap|pre-line)$/i],
        margin: SAFE_LENGTH_VALUE,
        'margin-top': SAFE_LENGTH_VALUE,
        'margin-right': SAFE_LENGTH_VALUE,
        'margin-bottom': SAFE_LENGTH_VALUE,
        'margin-left': SAFE_LENGTH_VALUE,
        padding: SAFE_LENGTH_VALUE,
        'padding-top': SAFE_LENGTH_VALUE,
        'padding-right': SAFE_LENGTH_VALUE,
        'padding-bottom': SAFE_LENGTH_VALUE,
        'padding-left': SAFE_LENGTH_VALUE,
        border: SAFE_BORDER_VALUE,
        'border-top': SAFE_BORDER_VALUE,
        'border-right': SAFE_BORDER_VALUE,
        'border-bottom': SAFE_BORDER_VALUE,
        'border-left': SAFE_BORDER_VALUE,
        'border-color': SAFE_COLOR_VALUE,
        'border-width': SAFE_LENGTH_VALUE,
        'border-style': [/^(?:none|solid|dashed|dotted|double)$/i],
        'border-radius': SAFE_LENGTH_VALUE,
        'border-collapse': [/^(?:collapse|separate)$/i],
        width: SAFE_LENGTH_VALUE,
        'max-width': SAFE_LENGTH_VALUE,
        'min-width': SAFE_LENGTH_VALUE,
        height: SAFE_LENGTH_VALUE,
        'max-height': SAFE_LENGTH_VALUE,
        'min-height': SAFE_LENGTH_VALUE,
        display: [/^(?:block|inline|inline-block|table|table-cell|table-row|flex|none)$/i],
        'box-sizing': [/^(?:border-box|content-box)$/i],
        'word-break': [/^(?:normal|break-word|break-all)$/i],
      },
    },
    allowedSchemes: ['http', 'https', 'mailto'],
    allowedSchemesByTag: {
      a: ['http', 'https', 'mailto'],
      img: ['data'],
    },
    allowProtocolRelative: false,
    disallowedTagsMode: 'discard',
    transformTags: {
      a: (tagName, attribs) => {
        const nextAttribs: Record<string, string> = {};
        if (attribs.href) {
          nextAttribs.href = attribs.href;
        }
        if (attribs.title) {
          nextAttribs.title = attribs.title;
        }
        if (attribs.style) {
          nextAttribs.style = attribs.style;
        }
        nextAttribs.rel = 'noopener noreferrer nofollow';
        nextAttribs.target = '_blank';
        return { tagName, attribs: nextAttribs };
      },
      img: (tagName, attribs) => {
        const src = attribs.src?.trim() ?? '';
        const srcset = attribs.srcset?.trim() ?? '';
        const nextAttribs: Record<string, string> = {};

        if (REMOTE_URL_PATTERN.test(src) || REMOTE_URL_PATTERN.test(srcset)) {
          hasRemoteContent = true;
          // Preserve non-tracking HTTPS image URL in data-remote-src so the user can opt-in to view images
          if (
            /^https?:\/\//i.test(src) &&
            !isLikelyTrackingPixel(src, attribs.width, attribs.height)
          ) {
            nextAttribs['data-remote-src'] = src;
          }
        } else if (SAFE_DATA_IMAGE_PATTERN.test(src)) {
          // Safe inline raster image (e.g. resolved cid: attachment) — makes zero network requests
          nextAttribs.src = src;
        }

        if (attribs.alt) {
          nextAttribs.alt = attribs.alt;
        }
        if (attribs.title) {
          nextAttribs.title = attribs.title;
        }
        if (attribs.width) {
          nextAttribs.width = attribs.width;
        }
        if (attribs.height) {
          nextAttribs.height = attribs.height;
        }
        if (attribs.align) {
          nextAttribs.align = attribs.align;
        }
        if (attribs.style) {
          nextAttribs.style = attribs.style;
        }
        return { tagName, attribs: nextAttribs };
      },
    },
  });

  return {
    html: sanitized.trim(),
    hasRemoteContent,
  };
}

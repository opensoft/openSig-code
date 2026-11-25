/// <reference lib="dom" />
// SPDX-License-Identifier: Apache-2.0

type Status = 'awaiting_review' | 'needs_evidence' | 'verified' | 'rejected' | 'superseded';
interface Entity {
  entity_id: string;
  legal_name: string;
  can_submit: boolean;
  can_review: boolean;
  can_read_private: boolean;
}
interface Receipt {
  submission_id: string;
  entity_id: string;
  evidence_type: string;
  media_type: string;
  version: string;
  filename?: string;
  digest: string;
}
interface Summary {
  receipt: Receipt;
  status: Status;
  review_revision: number;
}
interface Review {
  disposition: Status;
  reviewed_at: string;
  effective_from?: string;
  effective_until?: string;
  notes?: string;
}
interface Submission extends Summary { reviews: Review[] }

const labels: Record<Status, string> = {
  awaiting_review: 'Awaiting review', needs_evidence: 'Needs evidence',
  verified: 'Verified', rejected: 'Rejected', superseded: 'Superseded',
};
const DOCX = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
const errorMessages: Record<string, string> = {
  forbidden: 'This operation is outside your assigned access.',
  not_found: 'This record is unavailable.',
  payload_too_large: 'Choose a file within the upload limit.',
  unsupported_media_type: 'Choose a PDF or DOCX file.',
  unsupported_pdf: 'The PDF could not be accepted.',
  invalid_request: 'Check the file or review fields and try again.',
  state_conflict: 'The evidence or corroboration does not meet the requirements for this decision.',
  idempotency_conflict: 'This upload changed. Choose the file again to start a new submission.',
  version_conflict: 'A newer review is available. Check its status before trying again.',
};

function element<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error('Missing corporate records control: ' + id);
  return found as T;
}

const operator = element<HTMLFormElement>('operator');
const tokenInput = element<HTMLInputElement>('access-token');
const disconnect = element<HTMLButtonElement>('disconnect');
const workspace = element('workspace');
const message = element('message');
const selector = element<HTMLSelectElement>('entity');
const upload = element<HTMLFormElement>('upload');
const evidenceType = element<HTMLSelectElement>('evidence-type');
const fileInput = element<HTMLInputElement>('file');
const records = element('records');
const more = element<HTMLButtonElement>('more');
const detail = element('detail');
const download = element<HTMLButtonElement>('download');
const review = element<HTMLFormElement>('review');
const reviews = element('history');
const notes = element<HTMLTextAreaElement>('notes');
const source = element<HTMLSelectElement>('source');
const reference = element<HTMLInputElement>('reference');
const from = element<HTMLInputElement>('effective-from');
const until = element<HTMLInputElement>('effective-until');
const replacement = element<HTMLInputElement>('replacement');
const candidates = element<HTMLDataListElement>('candidates');

let token = '';
let entities: Entity[] = [];
let submissions: Summary[] = [];
let current: Submission | undefined;
let cursor: string | null = null;
let busy = false;
let attempt: { file: File; type: string; entity: string; key: string } | undefined;

class RequestError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

function announce(text: string, error = false): void {
  message.textContent = text;
  message.toggleAttribute('data-error', error);
}

function setBusy(value: boolean): void {
  busy = value;
  selector.disabled = value;
  for (const control of document.querySelectorAll<HTMLButtonElement>('button')) control.disabled = value;
  workspace.setAttribute('aria-busy', String(value));
}

async function send(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (token) headers.set('authorization', 'Bearer ' + token);
  const response = await fetch(path, { ...init, headers, cache: 'no-store', redirect: 'error' });
  if (response.ok) return response;
  const failure = await response.json().catch(() => ({})) as { code?: string };
  throw new RequestError(response.status, failure.code ?? '');
}

async function json<T>(path: string, init?: RequestInit): Promise<T> {
  return (await send(path, init)).json() as Promise<T>;
}

function selected(): Entity | undefined {
  return entities.find((item) => item.entity_id === selector.value);
}

function listPath(entityId: string): string {
  return '/v1/authority/entities/' + encodeURIComponent(entityId) + '/submissions';
}

function recordPath(receipt: Receipt): string {
  return listPath(receipt.entity_id) + '/' + encodeURIComponent(receipt.submission_id);
}

function name(receipt: Receipt): string {
  const label = [...evidenceType.options].find((item) => item.value === receipt.evidence_type)?.text;
  return receipt.filename ?? label ?? 'Evidence';
}

function displayRecords(): void {
  const items = submissions.map((item) => {
    const li = document.createElement('li');
    const link = document.createElement('a');
    link.href = recordPath(item.receipt);
    link.textContent = name(item.receipt);
    if (current?.receipt.submission_id === item.receipt.submission_id) link.setAttribute('aria-current', 'true');
    link.addEventListener('click', (event) => {
      event.preventDefault();
      void run(async () => displayDetail(await json<Submission>(recordPath(item.receipt))));
    });
    const status = document.createElement('span');
    status.className = 'status';
    status.dataset['status'] = item.status;
    status.textContent = labels[item.status];
    li.append(link, status);
    return li;
  });
  records.replaceChildren(...items);
  element('empty').hidden = items.length !== 0;
  more.hidden = cursor === null;
}

function rememberSelection(receipt?: Receipt): void {
  const url = new URL(window.location.href);
  url.hash = selector.value + (receipt ? '/' + receipt.submission_id : '');
  window.history.replaceState(null, '', url);
}

function displayDetail(value?: Submission): void {
  const changed = current?.receipt.submission_id !== value?.receipt.submission_id;
  current = value;
  detail.hidden = value === undefined;
  displayRecords();
  if (!value) {
    element('record-id').textContent = '';
    element('digest').textContent = '';
    reviews.replaceChildren();
    candidates.replaceChildren();
    return;
  }
  if (changed) review.reset();
  rememberSelection(value.receipt);
  const scope = selected();
  element('record-id').textContent = value.receipt.submission_id;
  element('digest').textContent = value.receipt.digest;
  download.hidden = !scope?.can_read_private;
  review.hidden = !scope?.can_review || value.status === 'superseded';
  reviews.hidden = value.reviews.length === 0;
  reviews.replaceChildren(...value.reviews.map((row) => {
    const item = document.createElement('li');
    const title = document.createElement('strong');
    title.textContent = labels[row.disposition] + ' · ' + row.reviewed_at.slice(0, 10);
    item.append(title);
    if (row.effective_from) {
      const dates = document.createElement('div');
      dates.textContent = 'Effective ' + row.effective_from.slice(0, 10) +
        (row.effective_until ? ' until ' + row.effective_until.slice(0, 10) + ' (exclusive)' : '');
      item.append(dates);
    }
    if (row.notes) {
      const text = document.createElement('div');
      text.textContent = row.notes;
      item.append(text);
    }
    return item;
  }));
  candidates.replaceChildren(...submissions.filter((item) => item.status === 'verified' &&
    item.receipt.evidence_type === value.receipt.evidence_type && item.receipt.digest !== value.receipt.digest,
  ).map(({ receipt }) => new Option(name(receipt), receipt.submission_id)));
}

function update(value: Submission): void {
  submissions = [value, ...submissions.filter((item) => item.receipt.submission_id !== value.receipt.submission_id)];
  displayDetail(value);
}

async function loadRecords(append = false): Promise<void> {
  const scope = selected();
  if (!scope) return;
  const query = append && cursor ? '?cursor=' + encodeURIComponent(cursor) : '';
  const page = await json<{ items: Summary[]; next_cursor: string | null }>(listPath(scope.entity_id) + query);
  if (append) {
    const known = new Set(submissions.map((item) => item.receipt.submission_id));
    submissions.push(...page.items.filter((item) => !known.has(item.receipt.submission_id)));
  } else {
    submissions = page.items;
  }
  cursor = page.next_cursor;
  upload.hidden = !scope.can_submit;
  displayDetail(current);
}

async function switchEntity(preferred?: string): Promise<void> {
  cursor = null;
  submissions = [];
  upload.hidden = true;
  upload.reset();
  attempt = undefined;
  displayDetail();
  rememberSelection();
  await loadRecords();
  if (preferred && /^[A-Za-z0-9_-]{16,64}$/.test(preferred)) {
    try {
      update(await json<Submission>(listPath(selector.value) + '/' + encodeURIComponent(preferred)));
    } catch (error) {
      if (!(error instanceof RequestError) || error.status !== 404) throw error;
    }
  }
}

async function connect(): Promise<void> {
  const response = await json<{ items: Entity[] }>('/v1/authority/entities');
  entities = response.items;
  operator.hidden = true;
  disconnect.hidden = !token;
  workspace.hidden = entities.length === 0;
  selector.replaceChildren(...entities.map((item) => new Option(item.legal_name, item.entity_id)));
  const [previous, preferred] = window.location.hash.slice(1).split('/', 2);
  const matched = previous !== undefined && entities.some((item) => item.entity_id === previous);
  if (matched) selector.value = previous;
  if (entities.length === 0) announce('No corporate records access is assigned to this account.');
  else await switchEntity(matched ? preferred : undefined);
}

function clearSession(): void {
  token = '';
  tokenInput.value = '';
  entities = [];
  submissions = [];
  cursor = null;
  attempt = undefined;
  selector.replaceChildren();
  upload.reset();
  review.reset();
  displayDetail();
  workspace.hidden = true;
  disconnect.hidden = true;
  operator.hidden = false;
}

async function run(action: () => Promise<void>): Promise<void> {
  if (busy) return;
  setBusy(true);
  announce('');
  try {
    await action();
  } catch (error) {
    if (error instanceof RequestError && error.status === 401) {
      clearSession();
      announce('Connect with an operator access token to continue.');
    } else {
      const text = error instanceof RequestError && Object.hasOwn(errorMessages, error.code) ? errorMessages[error.code] : undefined;
      announce(text ?? 'The request could not be completed.', true);
    }
  } finally {
    setBusy(false);
  }
}

operator.addEventListener('submit', (event) => {
  event.preventDefault();
  token = tokenInput.value.trim();
  tokenInput.value = '';
  void run(connect);
});
disconnect.addEventListener('click', () => {
  clearSession();
  rememberSelection();
  announce('Operator access token cleared.');
});
selector.addEventListener('change', () => { void run(switchEntity); });
more.addEventListener('click', () => { void run(() => loadRecords(true)); });

upload.addEventListener('submit', (event) => {
  event.preventDefault();
  const scope = selected();
  const file = fileInput.files?.item(0);
  if (!scope?.can_submit || !file) return;
  const type = evidenceType.value;
  const filename = file.name.toLowerCase();
  const mediaType = filename.endsWith('.pdf') ? 'application/pdf' : filename.endsWith('.docx') ? DOCX : '';
  if (!mediaType || file.size > 8 * 1024 * 1024) {
    announce('Choose a PDF or DOCX file no larger than 8 MB.', true);
    return;
  }
  if (!attempt || attempt.file !== file || attempt.type !== type || attempt.entity !== scope.entity_id) {
    attempt = { file, type, entity: scope.entity_id, key: crypto.randomUUID() };
  }
  const key = attempt.key;
  void run(async () => {
    update(await json<Submission>(listPath(scope.entity_id) + '?evidence_type=' + encodeURIComponent(type), {
      method: 'POST', body: file,
      headers: { 'content-type': mediaType, 'idempotency-key': key, 'x-evidence-filename': encodeURIComponent(file.name) },
    }));
    fileInput.value = '';
    attempt = undefined;
    announce('Evidence submitted for review.');
  });
});

review.addEventListener('submit', (event) => event.preventDefault());
for (const button of review.querySelectorAll<HTMLButtonElement>('button[data-review]')) {
  button.addEventListener('click', () => {
    const submission = current;
    if (!submission || !selected()?.can_review) return;
    const disposition = button.dataset['review'];
    const body: Record<string, unknown> = { disposition, expected_review_revision: submission.review_revision };
    if (notes.value) body['notes'] = notes.value;
    if (disposition === 'verified') {
      if (!source.value || !reference.value.trim() || !from.value || (until.value && until.value <= from.value)) {
        announce('Choose the source and enter a reference and valid effective dates.', true);
        return;
      }
      body['corroboration'] = { source: source.value, reference: reference.value.trim(),
        effective_from: from.value, ...(until.value ? { effective_until: until.value } : {}) };
    } else if (disposition === 'superseded') {
      body['replacement_submission_id'] = replacement.value.trim();
      if (!body['replacement_submission_id']) {
        announce('Enter the verified replacement submission ID.', true);
        return;
      }
    }
    void run(async () => {
      try {
        update(await json<Submission>(recordPath(submission.receipt) + '/reviews', {
          method: 'POST', body: JSON.stringify(body), headers: { 'content-type': 'application/json' },
        }));
        review.reset();
        announce('Review decision recorded.');
      } catch (error) {
        if (error instanceof RequestError && error.code === 'version_conflict') {
          update(await json<Submission>(recordPath(submission.receipt)));
        }
        throw error;
      }
    });
  });
}

download.addEventListener('click', () => {
  const receipt = current?.receipt;
  if (!receipt || !selected()?.can_read_private) return;
  void run(async () => {
    const response = await send(recordPath(receipt) + '/versions/' + encodeURIComponent(receipt.version) + '/content');
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement('a');
    link.href = url;
    link.download = receipt.filename ?? (receipt.media_type === DOCX ? 'corporate-evidence.docx' : 'corporate-evidence.pdf');
    link.hidden = true;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
  });
});

void run(connect);
export {};

import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import {
  AtSign,
  Bold,
  Code,
  Download,
  Info,
  Italic,
  Link2,
  List,
  ListOrdered,
  Loader2,
  MessageSquare,
  Paperclip,
  Send,
  X,
} from "lucide-react";
import type { MentionableUser, VulnerabilityComment } from "../types";
import {
  createFindingComment,
  downloadCommentAttachment,
  fetchFindingComments,
  fetchMentionableUsers,
} from "../services/api";

interface FindingConversationProps {
  findingId: string;
  onCountChange?: (count: number) => void;
  onCommentPosted?: () => Promise<void>;
}

const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;

const AVATAR_TONES = [
  "border-[#3B82F6]/40 bg-[#3B82F6]/15 text-[#93C5FD]",
  "border-[#38BDF8]/40 bg-[#38BDF8]/15 text-[#7DD3FC]",
  "border-[#10B981]/40 bg-[#10B981]/15 text-[#6EE7B7]",
  "border-[#F97316]/40 bg-[#F97316]/15 text-[#FDBA74]",
  "border-[#EAB308]/40 bg-[#EAB308]/15 text-[#FDE047]",
];

function avatarToneFor(seed: string): string {
  let hash = 0;
  for (let i = 0; i < seed.length; i += 1) {
    hash = (hash * 31 + seed.charCodeAt(i)) >>> 0;
  }
  return AVATAR_TONES[hash % AVATAR_TONES.length];
}

function formatRoleLabel(role: string): string {
  switch (role) {
    case "Admin":
      return "Admin";
    case "SecOps":
      return "SecOps";
    case "DevOps_Lead":
      return "DevOps Lead";
    case "Auditor":
      return "Auditor";
    default:
      return role || "Member";
  }
}

function formatBytes(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(2)} MB`;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function renderInlineMarkdown(
  text: string,
  mentionNames: string[],
  keyPrefix: string
): ReactNode[] {
  const escapedMentions = mentionNames
    .filter((n) => n.trim().length > 0)
    .sort((a, b) => b.length - a.length)
    .map((n) => `@${escapeRegExp(n.trim())}`);

  const parts: string[] = [
    "\\*\\*[^*]+\\*\\*",
    "`[^`]+`",
    "\\[[^\\]]+\\]\\(https?:\\/\\/[^\\s)]+\\)",
    "\\*[^*\\n]+\\*",
  ];
  if (escapedMentions.length > 0) {
    parts.unshift(`(?:${escapedMentions.join("|")})`);
  } else {
    parts.push("@[A-Za-z0-9._-]+(?:\\s[A-Z][a-zA-Z0-9._-]+)?");
  }

  const tokenRe = new RegExp(`(${parts.join("|")})`, "gi");
  const nodes: ReactNode[] = [];
  let lastIdx = 0;
  let match: RegExpExecArray | null = tokenRe.exec(text);
  let seq = 0;

  while (match !== null) {
    if (match.index > lastIdx) {
      nodes.push(text.slice(lastIdx, match.index));
    }
    const token = match[0];
    const k = `${keyPrefix}-${seq++}`;

    if (token.startsWith("@")) {
      nodes.push(
        <span
          key={k}
          className="inline-flex items-center rounded border border-[#3B82F6]/40 bg-[#3B82F6]/15 px-1.5 py-0.5 font-mono text-[11px] font-medium text-[#93C5FD]"
        >
          {token}
        </span>
      );
    } else if (token.startsWith("**") && token.endsWith("**")) {
      nodes.push(
        <strong key={k} className="font-semibold text-[#F1F5F9]">
          {token.slice(2, -2)}
        </strong>
      );
    } else if (token.startsWith("`") && token.endsWith("`")) {
      nodes.push(
        <code
          key={k}
          className="rounded border border-[#1E293B] bg-[#0B0F19] px-1.5 py-0.5 font-mono text-[11px] text-[#7DD3FC]"
        >
          {token.slice(1, -1)}
        </code>
      );
    } else if (token.startsWith("[") && token.includes("](") && token.endsWith(")")) {
      const splitIdx = token.indexOf("](");
      const label = token.slice(1, splitIdx);
      const href = token.slice(splitIdx + 2, -1);
      nodes.push(
        <a
          key={k}
          href={href}
          target="_blank"
          rel="noopener noreferrer"
          className="text-[#60A5FA] underline decoration-[#3B82F6]/50 underline-offset-2 hover:text-[#93C5FD]"
        >
          {label}
        </a>
      );
    } else if (token.startsWith("*") && token.endsWith("*")) {
      nodes.push(
        <em key={k} className="italic text-[#F1F5F9]">
          {token.slice(1, -1)}
        </em>
      );
    } else {
      nodes.push(token);
    }

    lastIdx = match.index + token.length;
    match = tokenRe.exec(text);
  }

  if (lastIdx < text.length) {
    nodes.push(text.slice(lastIdx));
  }
  return nodes;
}

function FormattedMessageBody({
  body,
  mentionedUsers,
}: {
  body: string;
  mentionedUsers: MentionableUser[];
}) {
  const mentionTokens = useMemo(
    () =>
      mentionedUsers.flatMap((u) => [u.full_name, u.email]).filter((v) => v && v.trim().length > 0),
    [mentionedUsers]
  );

  const lines = body.split(/\r?\n/);
  const blocks: ReactNode[] = [];
  let idx = 0;

  while (idx < lines.length) {
    const line = lines[idx];
    if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (idx < lines.length && /^\s*[-*]\s+/.test(lines[idx])) {
        items.push(lines[idx].replace(/^\s*[-*]\s+/, ""));
        idx += 1;
      }
      blocks.push(
        <ul key={`ul-${idx}`} className="list-disc space-y-1 pl-5 text-xs leading-relaxed text-[#F1F5F9]">
          {items.map((item, i) => (
            <li key={`uli-${idx}-${i}`}>
              {renderInlineMarkdown(item, mentionTokens, `uli-${idx}-${i}`)}
            </li>
          ))}
        </ul>
      );
      continue;
    }

    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (idx < lines.length && /^\s*\d+\.\s+/.test(lines[idx])) {
        items.push(lines[idx].replace(/^\s*\d+\.\s+/, ""));
        idx += 1;
      }
      blocks.push(
        <ol key={`ol-${idx}`} className="list-decimal space-y-1 pl-5 text-xs leading-relaxed text-[#F1F5F9]">
          {items.map((item, i) => (
            <li key={`oli-${idx}-${i}`}>
              {renderInlineMarkdown(item, mentionTokens, `oli-${idx}-${i}`)}
            </li>
          ))}
        </ol>
      );
      continue;
    }

    if (line.trim() === "") {
      idx += 1;
      continue;
    }

    blocks.push(
      <p key={`p-${idx}`} className="whitespace-pre-wrap text-xs leading-relaxed text-[#F1F5F9]">
        {renderInlineMarkdown(line, mentionTokens, `p-${idx}`)}
      </p>
    );
    idx += 1;
  }

  return <div className="space-y-1.5">{blocks}</div>;
}

export function FindingConversation({
  findingId,
  onCountChange,
  onCommentPosted,
}: FindingConversationProps) {
  const [comments, setComments] = useState<VulnerabilityComment[]>([]);
  const [mentionable, setMentionable] = useState<MentionableUser[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [body, setBody] = useState("");
  const [mentionedIds, setMentionedIds] = useState<string[]>([]);
  const [files, setFiles] = useState<File[]>([]);

  // @mention autocomplete state
  const [mentionQuery, setMentionQuery] = useState<string | null>(null);
  const [mentionAnchor, setMentionAnchor] = useState<number>(-1);
  const [activeMentionIdx, setActiveMentionIdx] = useState(0);

  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setErrorMsg(null);
    Promise.all([fetchFindingComments(findingId), fetchMentionableUsers()])
      .then(([thread, usersList]) => {
        if (cancelled) return;
        setComments(thread);
        setMentionable(usersList);
        onCountChange?.(thread.length);
      })
      .catch(() => {
        if (!cancelled) setErrorMsg("Could not load conversation history.");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [findingId, onCountChange]);

  const filteredMentions = useMemo(() => {
    if (mentionQuery === null) return [];
    const q = mentionQuery.trim().toLowerCase();
    return mentionable.filter(
      (u) =>
        !q ||
        u.full_name.toLowerCase().includes(q) ||
        u.email.toLowerCase().includes(q) ||
        u.role.toLowerCase().includes(q)
    );
  }, [mentionable, mentionQuery]);

  const trackedMentionUsers = useMemo(
    () => mentionable.filter((u) => mentionedIds.includes(u.id)),
    [mentionable, mentionedIds]
  );

  function updateMentionTrigger(nextValue: string, caretPos: number) {
    const beforeCaret = nextValue.slice(0, caretPos);
    const match = /(?:^|[\s(])@([^\s@]{0,40})$/.exec(beforeCaret);
    if (match) {
      const atIdx = beforeCaret.lastIndexOf("@");
      setMentionAnchor(atIdx);
      setMentionQuery(match[1]);
      setActiveMentionIdx(0);
    } else {
      setMentionAnchor(-1);
      setMentionQuery(null);
    }
  }

  function handleBodyChange(e: ChangeEvent<HTMLTextAreaElement>) {
    const val = e.target.value;
    setBody(val);
    updateMentionTrigger(val, e.target.selectionStart ?? val.length);
  }

  function insertMention(user: MentionableUser) {
    const el = textareaRef.current;
    const caret = el?.selectionStart ?? body.length;
    const start = mentionAnchor >= 0 ? mentionAnchor : caret;
    const replacement = `@${user.full_name} `;
    const nextValue = body.slice(0, start) + replacement + body.slice(caret);
    setBody(nextValue);
    setMentionedIds((prev) => (prev.includes(user.id) ? prev : [...prev, user.id]));
    setMentionAnchor(-1);
    setMentionQuery(null);

    window.requestAnimationFrame(() => {
      if (textareaRef.current) {
        const nextPos = start + replacement.length;
        textareaRef.current.focus();
        textareaRef.current.setSelectionRange(nextPos, nextPos);
      }
    });
  }

  function handleTextareaKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (mentionQuery !== null && filteredMentions.length > 0) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setActiveMentionIdx((prev) => (prev + 1) % filteredMentions.length);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        setActiveMentionIdx(
          (prev) => (prev - 1 + filteredMentions.length) % filteredMentions.length
        );
        return;
      }
      if (e.key === "Enter" || e.key === "Tab") {
        e.preventDefault();
        insertMention(filteredMentions[activeMentionIdx] ?? filteredMentions[0]);
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        setMentionQuery(null);
        setMentionAnchor(-1);
      }
    }
  }

  function applyFormat(
    prefix: string,
    suffix: string,
    placeholder: string,
    lineMode = false
  ) {
    const el = textareaRef.current;
    if (!el) return;
    const start = el.selectionStart ?? body.length;
    const end = el.selectionEnd ?? body.length;
    const selected = body.slice(start, end) || placeholder;

    let inserted: string;
    if (lineMode) {
      const lines = selected.split(/\r?\n/);
      inserted = lines
        .map((ln, i) => (prefix === "1. " ? `${i + 1}. ${ln}` : `${prefix}${ln}`))
        .join("\n");
    } else {
      inserted = `${prefix}${selected}${suffix}`;
    }

    const nextValue = body.slice(0, start) + inserted + body.slice(end);
    setBody(nextValue);
    window.requestAnimationFrame(() => {
      if (textareaRef.current) {
        const selStart = start + (lineMode ? 0 : prefix.length);
        const selEnd = selStart + (lineMode ? inserted.length : selected.length);
        textareaRef.current.focus();
        textareaRef.current.setSelectionRange(selStart, selEnd);
      }
    });
  }

  function triggerAtInsert() {
    const el = textareaRef.current;
    const pos = el?.selectionStart ?? body.length;
    const needsSpace = pos > 0 && !/\s/.test(body[pos - 1]);
    const token = needsSpace ? " @" : "@";
    const nextValue = body.slice(0, pos) + token + body.slice(pos);
    const nextCaret = pos + token.length;
    setBody(nextValue);
    updateMentionTrigger(nextValue, nextCaret);
    window.requestAnimationFrame(() => {
      if (textareaRef.current) {
        textareaRef.current.focus();
        textareaRef.current.setSelectionRange(nextCaret, nextCaret);
      }
    });
  }

  function handleFilePick(e: ChangeEvent<HTMLInputElement>) {
    const picked = Array.from(e.target.files ?? []);
    if (picked.length === 0) return;
    const oversized = picked.find((f) => f.size > MAX_ATTACHMENT_BYTES);
    if (oversized) {
      setErrorMsg(`Attachment "${oversized.name}" exceeds the 10 MB size limit.`);
      e.target.value = "";
      return;
    }
    setErrorMsg(null);
    setFiles((prev) => [...prev, ...picked].slice(0, 5));
    e.target.value = "";
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!body.trim()) {
      setErrorMsg("Enter a message before submitting.");
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const created = await createFindingComment(findingId, {
        body: body.trim(),
        mentioned_user_ids: mentionedIds,
        files,
      });
      const updatedList = [...comments, created];
      setComments(updatedList);
      onCountChange?.(updatedList.length);
      setBody("");
      setMentionedIds([]);
      setFiles([]);
      setMentionQuery(null);
      setMentionAnchor(-1);
      if (onCommentPosted) {
        await onCommentPosted();
      }
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        "Could not post message.";
      setErrorMsg(detail);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleDownload(attId: string, filename: string) {
    setDownloadingId(attId);
    try {
      await downloadCommentAttachment(attId, filename);
    } catch {
      setErrorMsg(`Failed to download "${filename}".`);
    } finally {
      setDownloadingId(null);
    }
  }

  return (
    <div className="space-y-5">
      {/* New Message Composer */}
      <form
        onSubmit={handleSubmit}
        className="space-y-3 rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <MessageSquare className="h-4 w-4 text-[#3B82F6]" />
            <h3 className="text-sm font-semibold text-[#F1F5F9]">New Message</h3>
          </div>

          <div
            role="toolbar"
            aria-label="Message formatting toolbar"
            className="flex flex-wrap items-center gap-1 rounded-lg border border-[#1E293B] bg-[#111827] p-1"
          >
            <button
              type="button"
              title="Bold"
              aria-label="Bold"
              onClick={() => applyFormat("**", "**", "bold text")}
              className="rounded p-1.5 text-[#94A3B8] transition hover:bg-[#172033] hover:text-[#F1F5F9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
            >
              <Bold className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              title="Italic"
              aria-label="Italic"
              onClick={() => applyFormat("*", "*", "italic text")}
              className="rounded p-1.5 text-[#94A3B8] transition hover:bg-[#172033] hover:text-[#F1F5F9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
            >
              <Italic className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              title="Inline code"
              aria-label="Inline code"
              onClick={() => applyFormat("`", "`", "code")}
              className="rounded p-1.5 text-[#94A3B8] transition hover:bg-[#172033] hover:text-[#F1F5F9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
            >
              <Code className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              title="Insert link"
              aria-label="Insert link"
              onClick={() => applyFormat("[", "](https://example.internal)", "reference")}
              className="rounded p-1.5 text-[#94A3B8] transition hover:bg-[#172033] hover:text-[#F1F5F9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
            >
              <Link2 className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              title="Bullet list"
              aria-label="Bullet list"
              onClick={() => applyFormat("- ", "", "list item", true)}
              className="rounded p-1.5 text-[#94A3B8] transition hover:bg-[#172033] hover:text-[#F1F5F9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
            >
              <List className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              title="Numbered list"
              aria-label="Numbered list"
              onClick={() => applyFormat("1. ", "", "step", true)}
              className="rounded p-1.5 text-[#94A3B8] transition hover:bg-[#172033] hover:text-[#F1F5F9] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
            >
              <ListOrdered className="h-3.5 w-3.5" />
            </button>
            <span aria-hidden="true" className="mx-0.5 h-4 w-px bg-[#1E293B]" />
            <button
              type="button"
              title="Mention teammate (@)"
              aria-label="Mention teammate"
              onClick={triggerAtInsert}
              className="rounded p-1.5 text-[#60A5FA] transition hover:bg-[#3B82F6]/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
            >
              <AtSign className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        <div className="relative">
          <label htmlFor="finding-comment-body" className="sr-only">
            Collaboration message
          </label>
          <textarea
            id="finding-comment-body"
            ref={textareaRef}
            rows={4}
            value={body}
            onChange={handleBodyChange}
            onKeyDown={handleTextareaKeyDown}
            placeholder="Share triage notes, remediation status, or type @ to mention a teammate..."
            className="w-full resize-y rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-2.5 text-base leading-relaxed text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:text-sm"
          />

          {/* @mention Autocomplete Dropdown */}
          {mentionQuery !== null && (
            <div
              role="listbox"
              aria-label="Mention a user"
              className="absolute left-0 right-0 top-full z-20 mt-1 max-h-52 overflow-y-auto overscroll-contain rounded-xl border border-[#3B82F6]/40 bg-[#172033] p-1.5"
            >
              {filteredMentions.length === 0 ? (
                <p className="px-3 py-2 text-xs text-[#64748B]">No matching active users.</p>
              ) : (
                filteredMentions.map((u, idx) => {
                  const isHighlighted = idx === activeMentionIdx;
                  return (
                    <button
                      key={u.id}
                      type="button"
                      role="option"
                      aria-selected={isHighlighted}
                      onMouseDown={(e) => {
                        e.preventDefault();
                        insertMention(u);
                      }}
                      className={`flex w-full items-center justify-between gap-3 rounded-lg px-2.5 py-2 text-left transition ${
                        isHighlighted ? "bg-[#3B82F6]/15" : "hover:bg-[#111827]"
                      }`}
                    >
                      <div className="flex min-w-0 items-center gap-2.5">
                        <span
                          className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-full border font-mono text-[11px] font-semibold ${avatarToneFor(
                            u.id
                          )}`}
                        >
                          {u.initials}
                        </span>
                        <div className="min-w-0">
                          <p className="truncate text-xs font-semibold text-[#F1F5F9]">
                            {u.full_name}
                          </p>
                          <p className="truncate font-mono text-[11px] text-[#94A3B8]">{u.email}</p>
                        </div>
                      </div>
                      <span className="shrink-0 rounded border border-[#1E293B] bg-[#0B0F19] px-2 py-0.5 font-mono text-[10px] text-[#94A3B8]">
                        {formatRoleLabel(u.role)}
                      </span>
                    </button>
                  );
                })
              )}
            </div>
          )}
        </div>

        {/* Mentioned Teammate Chips */}
        {trackedMentionUsers.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#64748B]">
              Notifying:
            </span>
            {trackedMentionUsers.map((u) => (
              <span
                key={u.id}
                className="inline-flex items-center gap-1 rounded-full border border-[#3B82F6]/40 bg-[#3B82F6]/12 px-2 py-0.5 font-mono text-[11px] text-[#93C5FD]"
              >
                @{u.full_name}
                <button
                  type="button"
                  aria-label={`Remove mention ${u.full_name}`}
                  onClick={() => setMentionedIds((prev) => prev.filter((id) => id !== u.id))}
                  className="text-[#93C5FD]/80 hover:text-white"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            ))}
          </div>
        )}

        {/* Pending File Attachments */}
        {files.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {files.map((f, idx) => (
              <span
                key={`${f.name}-${idx}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#111827] px-2.5 py-1 text-xs text-[#F1F5F9]"
              >
                <Paperclip className="h-3 w-3 shrink-0 text-[#3B82F6]" />
                <span className="max-w-[180px] truncate font-mono text-[11px]">{f.name}</span>
                <span className="font-mono text-[10px] text-[#64748B]">{formatBytes(f.size)}</span>
                <button
                  type="button"
                  aria-label={`Remove ${f.name}`}
                  onClick={() => setFiles((prev) => prev.filter((_, i) => i !== idx))}
                  className="text-[#94A3B8] hover:text-[#FCA5A5]"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            ))}
          </div>
        )}

        <p className="flex items-center gap-1.5 text-[11px] text-[#64748B]">
          <Info className="h-3.5 w-3.5 shrink-0 text-[#64748B]" />
          <span>Note: This message box should not be used to store sensitive information.</span>
        </p>

        {errorMsg && (
          <div
            role="alert"
            className="rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/12 px-3 py-2 text-xs text-[#FCA5A5]"
          >
            {errorMsg}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#1E293B] pt-3">
          <div>
            <input
              ref={fileInputRef}
              id="comment-attachment-input"
              type="file"
              multiple
              accept=".png,.jpg,.jpeg,.gif,.webp,.pdf,.txt,.log,.md,.csv,.json,.xml,.yaml,.yml,.har,.pcap,.zip,.docx,.xlsx"
              onChange={handleFilePick}
              className="sr-only"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#111827] px-3 py-1.5 text-xs font-medium text-[#F1F5F9] transition hover:border-[#3B82F6]/50 hover:bg-[#172033] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6]"
            >
              <Paperclip className="h-3.5 w-3.5 text-[#3B82F6]" />
              <span>Attachments</span>
            </button>
          </div>

          <button
            type="submit"
            disabled={submitting || !body.trim()}
            className="inline-flex items-center gap-2 rounded-lg bg-[#3B82F6] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#2563EB] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#93C5FD] disabled:cursor-not-allowed disabled:opacity-50"
          >
            {submitting ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Send className="h-3.5 w-3.5" />
            )}
            <span>{submitting ? "Posting..." : "Add Message"}</span>
          </button>
        </div>
      </form>

      {/* Message History */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#94A3B8]">
            Message History ({comments.length})
          </h3>
        </div>

        {loading ? (
          <div className="py-8 text-center text-xs text-[#94A3B8]">
            Loading conversation thread...
          </div>
        ) : comments.length === 0 ? (
          <div className="rounded-xl border border-dashed border-[#1E293B] bg-[#0B0F19] py-10 text-center">
            <MessageSquare className="mx-auto h-6 w-6 text-[#64748B]" />
            <p className="mt-2 text-xs text-[#94A3B8]">No message history.</p>
          </div>
        ) : (
          <ol className="space-y-3">
            {comments.map((msg) => (
              <li
                key={msg.id}
                className="rounded-xl border border-[#1E293B] bg-[#0B0F19] p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span
                      className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-full border font-mono text-xs font-semibold ${avatarToneFor(
                        msg.author_id
                      )}`}
                    >
                      {msg.author_initials}
                    </span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate text-xs font-semibold text-[#F1F5F9]">
                          {msg.author_name}
                        </span>
                        <span className="rounded border border-[#1E293B] bg-[#111827] px-1.5 py-0.5 font-mono text-[10px] text-[#94A3B8]">
                          {formatRoleLabel(msg.author_role)}
                        </span>
                      </div>
                      <p className="truncate font-mono text-[11px] text-[#64748B]">
                        {msg.author_email}
                      </p>
                    </div>
                  </div>
                  <time
                    dateTime={msg.created_at}
                    className="shrink-0 font-mono text-[11px] tabular-nums text-[#64748B]"
                  >
                    {new Date(msg.created_at).toLocaleString()}
                  </time>
                </div>

                <div className="mt-3 border-t border-[#1E293B] pt-3">
                  <FormattedMessageBody body={msg.body} mentionedUsers={msg.mentioned_users} />
                </div>

                {msg.attachments.length > 0 && (
                  <div className="mt-3 flex flex-wrap gap-2 border-t border-[#1E293B] pt-3">
                    {msg.attachments.map((att) => (
                      <button
                        key={att.id}
                        type="button"
                        disabled={downloadingId === att.id}
                        onClick={() => handleDownload(att.id, att.filename)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#111827] px-2.5 py-1.5 text-xs text-[#F1F5F9] transition hover:border-[#3B82F6]/50 hover:text-[#93C5FD] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] disabled:opacity-50"
                      >
                        {downloadingId === att.id ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin text-[#3B82F6]" />
                        ) : (
                          <Download className="h-3.5 w-3.5 text-[#3B82F6]" />
                        )}
                        <span className="max-w-[200px] truncate font-mono text-[11px]">
                          {att.filename}
                        </span>
                        <span className="font-mono text-[10px] tabular-nums text-[#64748B]">
                          ({formatBytes(att.size_bytes)})
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </li>
            ))}
          </ol>
        )}
      </div>
    </div>
  );
}

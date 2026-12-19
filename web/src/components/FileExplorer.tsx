import React, { useState, useEffect, useRef, useCallback, useId, useMemo } from 'react';
import {
  FaFolder,
  FaFile,
  FaFileCode,
  FaFileAlt,
  FaFileImage,
  FaFileArchive,
  FaTerminal,
  FaCog,
  FaChevronRight,
  FaUpload,
  FaDownload,
  FaTrash,
  FaTrashRestore,
  FaUndo,
  FaEdit,
  FaFolderPlus,
  FaArrowUp,
  FaSave,
  FaTimes,
  FaSpinner,
  FaFileMedical,
  FaSync,
  FaSearch,
  FaThLarge,
  FaList,
  FaPen,
} from 'react-icons/fa';
import { useToast } from '../context/ToastContext';
import { useModal } from '../context/ModalContext';
import { useAuth } from '../context/AuthContext';

interface FileInfo {
  name: string;
  path: string;
  is_dir: boolean;
  size: number;
  permissions: string;
  modified_at: string;
}

interface TrashItem {
  id: string;
  name: string;
  original_path: string;
  is_dir: boolean;
  size: number;
  deleted_at: number;
  expires_at: number;
  deleted_by: string;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatDaysRemaining(expiresAt: number): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const diffSec = expiresAt - nowSec;
  if (diffSec <= 0) return 'Expiring soon';
  const days = Math.ceil(diffSec / 86400);
  return `${days}d left`;
}

function getFileIcon(name: string, isDir: boolean, size = '1.1rem'): React.ReactNode {
  if (isDir) {
    return <FaFolder style={{ color: 'var(--accent-color)', fontSize: size, flexShrink: 0 }} />;
  }
  const lower = name.toLowerCase();
  const ext = lower.includes('.') ? lower.slice(lower.lastIndexOf('.')) : '';

  if (ext === '.rs') {
    return <FaCog style={{ color: '#f97316', fontSize: size, flexShrink: 0 }} />;
  }
  if (['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'].includes(ext)) {
    return <FaFileCode style={{ color: '#38bdf8', fontSize: size, flexShrink: 0 }} />;
  }
  if (['.json', '.toml', '.yaml', '.yml', '.xml', '.ini', '.conf'].includes(ext)) {
    return <FaFileCode style={{ color: '#fbbf24', fontSize: size, flexShrink: 0 }} />;
  }
  if (['.sh', '.bash', '.zsh'].includes(ext)) {
    return <FaTerminal style={{ color: '#4ade80', fontSize: size, flexShrink: 0 }} />;
  }
  if (['.md', '.txt', '.log', '.csv'].includes(ext)) {
    return <FaFileAlt style={{ color: '#cbd5e1', fontSize: size, flexShrink: 0 }} />;
  }
  if (['.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico', '.bmp'].includes(ext)) {
    return <FaFileImage style={{ color: '#f472b6', fontSize: size, flexShrink: 0 }} />;
  }
  if (['.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar'].includes(ext)) {
    return <FaFileArchive style={{ color: '#a78bfa', fontSize: size, flexShrink: 0 }} />;
  }
  return <FaFile style={{ color: '#94a3b8', fontSize: size, flexShrink: 0 }} />;
}

export const FileExplorer: React.FC<{ initialPath?: string }> = ({ initialPath }) => {
  const [currentPath, setCurrentPath] = useState(initialPath || '/');
  const [files, setFiles] = useState<FileInfo[]>([]);
  const [loading, setLoading] = useState(true);

  const [viewMode, setViewMode] = useState<'list' | 'grid'>('list');
  const [searchQuery, setSearchQuery] = useState('');
  const [editingPathBar, setEditingPathBar] = useState(false);
  const [pathInput, setPathInput] = useState(initialPath || '/');

  const [showTrash, setShowTrash] = useState(false);
  const [trashItems, setTrashItems] = useState<TrashItem[]>([]);
  const [trashLoading, setTrashLoading] = useState(false);

  const [editingFile, setEditingFile] = useState<string | null>(null);
  const [fileContent, setFileContent] = useState('');
  const [originalContent, setOriginalContent] = useState('');
  const [savingFile, setSavingFile] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const createDialogRef = useRef<HTMLDialogElement>(null);
  const editorTextareaRef = useRef<HTMLTextAreaElement>(null);
  const editorGutterRef = useRef<HTMLDivElement>(null);
  const createTitleId = useId();
  const [createTarget, setCreateTarget] = useState<{ isDir: boolean } | null>(null);
  const [createName, setCreateName] = useState('');
  const [creatingItem, setCreatingItem] = useState(false);

  const { addToast } = useToast();
  const { confirm } = useModal();
  const { canOperate, isAdmin } = useAuth();

  const isDirty = editingFile !== null && fileContent !== originalContent;

  useEffect(() => {
    const dlg = createDialogRef.current;
    if (!dlg) return;
    if (createTarget && !dlg.open) {
      dlg.showModal();
    } else if (!createTarget && dlg.open) {
      dlg.close();
    }
  }, [createTarget]);

  const fetchFiles = useCallback(
    async (path: string) => {
      setLoading(true);
      try {
        const res = await fetch(`/api/files/list?path=${encodeURIComponent(path)}`);
        if (!res.ok) throw new Error(await res.text());
        const data = await res.json();
        setFiles(data);
        setCurrentPath(path);
        setPathInput(path);
        setEditingPathBar(false);
      } catch {
        addToast('Failed to read directory', 'error');
      } finally {
        setLoading(false);
      }
    },
    [addToast]
  );

  const fetchTrash = useCallback(async () => {
    if (!isAdmin()) return;
    setTrashLoading(true);
    try {
      const res = await fetch('/api/files/trash');
      if (!res.ok) throw new Error(await res.text());
      const data: TrashItem[] = await res.json();
      setTrashItems(data);
    } catch {
      addToast('Failed to load Trash Bin', 'error');
    } finally {
      setTrashLoading(false);
    }
  }, [addToast, isAdmin]);

  useEffect(() => {
    fetchFiles(initialPath || '/');
  }, [fetchFiles, initialPath]);

  useEffect(() => {
    if (isAdmin()) {
      fetchTrash();
    }
  }, [fetchTrash, isAdmin]);

  const navigateTo = (path: string) => {
    setShowTrash(false);
    fetchFiles(path);
  };

  const navigateUp = () => {
    if (currentPath === '/') return;
    const parts = currentPath.split('/').filter(Boolean);
    parts.pop();
    const newPath = '/' + parts.join('/');
    fetchFiles(newPath);
  };

  const handlePathSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = pathInput.trim() || '/';
    navigateTo(trimmed);
  };

  const handleCreate = (isDir: boolean) => {
    setCreateName('');
    setCreateTarget({ isDir });
  };

  const submitCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!createTarget) return;
    const name = createName.trim();
    if (!name) return;

    const targetPath = currentPath.endsWith('/')
      ? `${currentPath}${name}`
      : `${currentPath}/${name}`;

    setCreatingItem(true);
    try {
      const res = await fetch('/api/files/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: targetPath, is_dir: createTarget.isDir }),
      });
      if (!res.ok) throw new Error(await res.text());
      addToast(`${createTarget.isDir ? 'Directory' : 'File'} created successfully`, 'success');
      setCreateTarget(null);
      setCreateName('');
      fetchFiles(currentPath);
    } catch {
      addToast(`Failed to create ${createTarget.isDir ? 'directory' : 'file'}`, 'error');
    } finally {
      setCreatingItem(false);
    }
  };

  const handleDelete = async (file: FileInfo) => {
    const ok = await confirm({
      title: `Move ${file.is_dir ? 'Directory' : 'File'} to Trash`,
      message: `Move "${file.name}" to the Trash Bin? Items in the Trash Bin are automatically permanently deleted after 30 days.`,
      confirmText: 'Move to Trash',
      type: 'danger',
    });
    if (!ok) return;
    try {
      const res = await fetch(`/api/files/delete?path=${encodeURIComponent(file.path)}`, {
        method: 'DELETE',
      });
      if (!res.ok) throw new Error(await res.text());
      addToast('Moved to Trash Bin', 'success');
      fetchFiles(currentPath);
      fetchTrash();
    } catch {
      addToast('Failed to move item to Trash Bin', 'error');
    }
  };

  const handleRestoreTrash = async (item: TrashItem) => {
    try {
      const res = await fetch('/api/files/trash/restore', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: item.id }),
      });
      if (res.status === 409) {
        addToast(`Cannot restore "${item.name}": destination already exists`, 'error');
        return;
      }
      if (!res.ok) throw new Error(await res.text());
      addToast(`Restored "${item.name}"`, 'success');
      fetchTrash();
      fetchFiles(currentPath);
    } catch {
      addToast(`Failed to restore "${item.name}"`, 'error');
    }
  };

  const handleDeleteTrashPermanent = async (item: TrashItem) => {
    const ok = await confirm({
      title: 'Delete Permanently',
      message: `Permanently delete "${item.name}"? This action cannot be undone.`,
      confirmText: 'Delete Forever',
      type: 'danger',
    });
    if (!ok) return;
    try {
      const res = await fetch(`/api/files/trash/delete?id=${encodeURIComponent(item.id)}`, {
        method: 'DELETE',
      });
      if (!res.ok) throw new Error(await res.text());
      addToast('Permanently deleted', 'success');
      fetchTrash();
    } catch {
      addToast('Failed to permanently delete item', 'error');
    }
  };

  const handleEmptyTrash = async () => {
    if (trashItems.length === 0) return;
    const ok = await confirm({
      title: 'Empty Trash Bin',
      message: `Permanently delete all ${trashItems.length} item(s) in the Trash Bin? This cannot be undone.`,
      confirmText: 'Empty Trash',
      type: 'danger',
    });
    if (!ok) return;
    try {
      const res = await fetch('/api/files/trash/empty', { method: 'DELETE' });
      if (!res.ok) throw new Error(await res.text());
      addToast('Trash Bin emptied', 'success');
      fetchTrash();
    } catch {
      addToast('Failed to empty Trash Bin', 'error');
    }
  };

  const handleEdit = async (file: FileInfo) => {
    if (file.is_dir) return;
    if (file.size > 5 * 1024 * 1024) {
      addToast('File too large to edit in browser (max 5MB)', 'error');
      return;
    }
    try {
      const res = await fetch(`/api/files/read?path=${encodeURIComponent(file.path)}`);
      if (!res.ok) throw new Error(await res.text());
      const data = await res.json();
      setFileContent(data);
      setOriginalContent(data);
      setEditingFile(file.path);
    } catch {
      addToast('Failed to read file or file is binary', 'error');
    }
  };

  const saveFile = useCallback(async () => {
    if (!editingFile || !canOperate() || savingFile) return;
    setSavingFile(true);
    try {
      const res = await fetch('/api/files/write', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: editingFile, content: fileContent }),
      });
      if (!res.ok) throw new Error(await res.text());
      setOriginalContent(fileContent);
      addToast('File saved successfully', 'success');
      fetchFiles(currentPath);
    } catch {
      addToast('Failed to save file', 'error');
    } finally {
      setSavingFile(false);
    }
  }, [editingFile, fileContent, canOperate, savingFile, addToast, fetchFiles, currentPath]);

  const closeEditor = async () => {
    if (isDirty) {
      const ok = await confirm({
        title: 'Unsaved Changes',
        message: 'You have unsaved changes. Close the editor and discard them?',
        confirmText: 'Discard & Close',
        type: 'danger',
      });
      if (!ok) return;
    }
    setEditingFile(null);
    setFileContent('');
    setOriginalContent('');
  };

  const handleUpload = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const uploadedFiles = event.target.files;
    if (!uploadedFiles || uploadedFiles.length === 0) return;

    const formData = new FormData();
    for (let i = 0; i < uploadedFiles.length; i++) {
      formData.append('file', uploadedFiles[i]);
    }

    try {
      addToast('Uploading file(s)...', 'info');
      const res = await fetch(`/api/files/upload?path=${encodeURIComponent(currentPath)}`, {
        method: 'POST',
        body: formData,
      });
      if (!res.ok) throw new Error(await res.text());
      addToast('Upload complete', 'success');
      fetchFiles(currentPath);
    } catch {
      addToast('Upload failed', 'error');
    } finally {
      event.target.value = '';
    }
  };

  const handleDownload = async (file: FileInfo) => {
    try {
      const url = `/api/files/download?path=${encodeURIComponent(file.path)}`;
      const res = await fetch(url);
      if (!res.ok) {
        addToast(`Download failed: ${res.statusText}`, 'error');
        return;
      }
      const blob = await res.blob();
      const downloadUrl = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = downloadUrl;
      link.download = file.name;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(downloadUrl);
    } catch {
      addToast('Error during file download', 'error');
    }
  };

  const filteredFiles = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return files;
    return files.filter((f) => f.name.toLowerCase().includes(q));
  }, [files, searchQuery]);

  const filteredTrash = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return trashItems;
    return trashItems.filter(
      (item) =>
        item.name.toLowerCase().includes(q) || item.original_path.toLowerCase().includes(q)
    );
  }, [trashItems, searchQuery]);

  const lineCount = useMemo(() => {
    if (!fileContent) return 1;
    return fileContent.split('\n').length;
  }, [fileContent]);

  const syncEditorScroll = () => {
    if (editorGutterRef.current && editorTextareaRef.current) {
      editorGutterRef.current.scrollTop = editorTextareaRef.current.scrollTop;
    }
  };

  const handleEditorKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
      e.preventDefault();
      saveFile();
      return;
    }
    if (e.key === 'Tab') {
      e.preventDefault();
      const el = e.currentTarget;
      const start = el.selectionStart;
      const end = el.selectionEnd;
      const next = fileContent.slice(0, start) + '  ' + fileContent.slice(end);
      setFileContent(next);
      requestAnimationFrame(() => {
        el.selectionStart = el.selectionEnd = start + 2;
      });
    }
  };

  const renderBreadcrumbs = () => {
    const parts = currentPath.split('/').filter(Boolean);
    if (editingPathBar) {
      return (
        <form onSubmit={handlePathSubmit} style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flex: 1 }}>
          <input
            type="text"
            value={pathInput}
            onChange={(e) => setPathInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                setPathInput(currentPath);
                setEditingPathBar(false);
              }
            }}
            autoFocus
            aria-label="Directory path"
            style={{
              flex: 1,
              minWidth: '180px',
              padding: '0.35rem 0.6rem',
              borderRadius: '6px',
              border: '1px solid var(--accent-color)',
              background: 'rgba(15, 23, 42, 0.7)',
              color: 'var(--text-primary)',
              fontFamily: 'monospace',
              fontSize: '0.85rem',
            }}
          />
          <button type="submit" className="btn-primary" style={{ padding: '0.35rem 0.7rem', fontSize: '0.8rem' }}>
            Go
          </button>
          <button
            type="button"
            className="btn-secondary"
            style={{ padding: '0.35rem 0.6rem', fontSize: '0.8rem' }}
            onClick={() => {
              setPathInput(currentPath);
              setEditingPathBar(false);
            }}
          >
            Cancel
          </button>
        </form>
      );
    }

    return (
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: '0.35rem',
          fontSize: '0.9rem',
          color: 'var(--text-secondary)',
          overflowX: 'auto',
          flex: 1,
          padding: '0.25rem 0.5rem',
          borderRadius: '6px',
          background: 'rgba(255,255,255,0.03)',
          border: '1px solid var(--glass-border)',
        }}
      >
        <button
          onClick={() => navigateTo('/')}
          style={{
            background: 'none',
            border: 'none',
            color: 'var(--accent-color)',
            cursor: 'pointer',
            fontWeight: 700,
            padding: '0.15rem 0.35rem',
          }}
        >
          /
        </button>
        {parts.map((part, index) => {
          const path = '/' + parts.slice(0, index + 1).join('/');
          return (
            <React.Fragment key={path}>
              <FaChevronRight style={{ fontSize: '0.65rem', opacity: 0.5, flexShrink: 0 }} />
              <button
                onClick={() => navigateTo(path)}
                style={{
                  background: 'none',
                  border: 'none',
                  color: index === parts.length - 1 ? 'var(--text-primary)' : 'var(--text-secondary)',
                  cursor: 'pointer',
                  fontWeight: index === parts.length - 1 ? 600 : 500,
                  whiteSpace: 'nowrap',
                }}
              >
                {part}
              </button>
            </React.Fragment>
          );
        })}
        <button
          onClick={() => {
            setPathInput(currentPath);
            setEditingPathBar(true);
          }}
          title="Edit path"
          aria-label="Edit path"
          className="btn-text"
          style={{ marginLeft: 'auto', padding: '0.2rem 0.4rem', fontSize: '0.75rem', opacity: 0.7 }}
        >
          <FaPen />
        </button>
      </div>
    );
  };

  if (editingFile) {
    const fileName = editingFile.split('/').pop() || editingFile;
    return (
      <div
        className="glass-panel fade-in"
        style={{
          padding: 0,
          height: 'calc(100vh - 10rem)',
          display: 'flex',
          flexDirection: 'column',
          overflow: 'hidden',
        }}
      >
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            padding: '0.85rem 1.25rem',
            borderBottom: '1px solid var(--glass-border)',
            background: 'rgba(255,255,255,0.02)',
            gap: '1rem',
            flexWrap: 'wrap',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', minWidth: 0 }}>
            {getFileIcon(fileName, false, '1.1rem')}
            <span
              style={{
                fontFamily: 'monospace',
                fontSize: '0.92rem',
                fontWeight: 600,
                color: 'var(--text-primary)',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
              title={editingFile}
            >
              {editingFile}
            </span>
            {isDirty && (
              <span
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.35rem',
                  fontSize: '0.75rem',
                  fontWeight: 600,
                  color: '#fbbf24',
                  background: 'rgba(251, 191, 36, 0.12)',
                  border: '1px solid rgba(251, 191, 36, 0.35)',
                  borderRadius: '999px',
                  padding: '0.15rem 0.55rem',
                }}
              >
                <span
                  style={{
                    width: '6px',
                    height: '6px',
                    borderRadius: '50%',
                    background: '#fbbf24',
                  }}
                />
                Unsaved
              </span>
            )}
          </div>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button
              onClick={saveFile}
              disabled={!canOperate() || savingFile}
              title={!canOperate() ? 'Operator role required to save files' : 'Save (Ctrl+S / Cmd+S)'}
              className="btn-primary"
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.4rem',
                padding: '0.45rem 0.9rem',
                opacity: !canOperate() ? 0.5 : 1,
              }}
            >
              {savingFile ? <FaSpinner className="animate-spin" /> : <FaSave />}
              <span>{savingFile ? 'Saving...' : 'Save'}</span>
            </button>
            <button
              onClick={closeEditor}
              className="btn-secondary"
              style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.45rem 0.9rem' }}
            >
              <FaTimes />
              <span>Close</span>
            </button>
          </div>
        </div>

        <div
          style={{
            flex: 1,
            display: 'flex',
            minHeight: 0,
            background: 'rgba(15, 23, 42, 0.72)',
          }}
        >
          <div
            ref={editorGutterRef}
            aria-hidden="true"
            style={{
              width: '3.5rem',
              padding: '0.85rem 0.5rem',
              textAlign: 'right',
              fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
              fontSize: '0.88rem',
              lineHeight: '1.5rem',
              color: 'rgba(148, 163, 184, 0.55)',
              background: 'rgba(15, 23, 42, 0.9)',
              borderRight: '1px solid var(--glass-border)',
              userSelect: 'none',
              overflow: 'hidden',
              flexShrink: 0,
            }}
          >
            {Array.from({ length: lineCount }, (_, idx) => (
              <div key={idx + 1}>{idx + 1}</div>
            ))}
          </div>
          <textarea
            ref={editorTextareaRef}
            value={fileContent}
            onChange={(e) => setFileContent(e.target.value)}
            onScroll={syncEditorScroll}
            onKeyDown={handleEditorKeyDown}
            spellCheck={false}
            style={{
              flex: 1,
              width: '100%',
              height: '100%',
              background: 'transparent',
              border: 'none',
              padding: '0.85rem 1rem',
              color: '#e2e8f0',
              fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
              fontSize: '0.88rem',
              lineHeight: '1.5rem',
              resize: 'none',
              outline: 'none',
              whiteSpace: 'pre',
              overflowWrap: 'normal',
              overflowX: 'auto',
            }}
          />
        </div>

        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            padding: '0.45rem 1.25rem',
            borderTop: '1px solid var(--glass-border)',
            background: 'rgba(255,255,255,0.02)',
            fontSize: '0.78rem',
            color: 'var(--text-secondary)',
          }}
        >
          <div style={{ display: 'flex', gap: '1.25rem' }}>
            <span>Lines: {lineCount}</span>
            <span>Characters: {fileContent.length}</span>
          </div>
          <span>Ctrl+S / Cmd+S to save · Tab inserts 2 spaces</span>
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', minWidth: 0 }} className="fade-in">
      {/* Top Toolbar */}
      <div
        className="glass-panel"
        style={{
          padding: '0.85rem 1rem',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.75rem',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
          <button
            onClick={navigateUp}
            disabled={showTrash || currentPath === '/'}
            className="btn-secondary"
            title="Up one directory"
            style={{ padding: '0.45rem 0.65rem', opacity: showTrash || currentPath === '/' ? 0.45 : 1 }}
          >
            <FaArrowUp />
          </button>
          <button
            onClick={() => (showTrash ? fetchTrash() : fetchFiles(currentPath))}
            className="btn-secondary"
            title="Refresh"
            style={{ padding: '0.45rem 0.65rem' }}
          >
            <FaSync className={loading || trashLoading ? 'animate-spin' : ''} />
          </button>

          {showTrash ? (
            <div
              style={{
                flex: 1,
                display: 'flex',
                alignItems: 'center',
                gap: '0.6rem',
                padding: '0.35rem 0.75rem',
                borderRadius: '6px',
                background: 'rgba(239, 68, 68, 0.08)',
                border: '1px solid rgba(239, 68, 68, 0.25)',
                color: 'var(--text-primary)',
                fontWeight: 600,
                fontSize: '0.9rem',
              }}
            >
              <FaTrashRestore style={{ color: '#f87171' }} />
              <span>Trash Bin</span>
              <span style={{ fontSize: '0.78rem', fontWeight: 400, color: 'var(--text-secondary)' }}>
                (Items auto-delete after 30 days)
              </span>
            </div>
          ) : (
            renderBreadcrumbs()
          )}
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
          {/* Search / filter */}
          <div style={{ position: 'relative', flex: '1 1 220px', maxWidth: '340px' }}>
            <FaSearch
              style={{
                position: 'absolute',
                left: '0.7rem',
                top: '50%',
                transform: 'translateY(-50%)',
                color: 'var(--text-secondary)',
                fontSize: '0.82rem',
                pointerEvents: 'none',
              }}
            />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={showTrash ? 'Filter trashed items...' : 'Filter files and folders...'}
              style={{
                width: '100%',
                boxSizing: 'border-box',
                padding: '0.42rem 2rem 0.42rem 2.1rem',
                borderRadius: '6px',
                border: '1px solid var(--glass-border)',
                background: 'rgba(15, 23, 42, 0.5)',
                color: 'var(--text-primary)',
                fontSize: '0.85rem',
              }}
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery('')}
                aria-label="Clear filter"
                className="btn-text"
                style={{
                  position: 'absolute',
                  right: '0.35rem',
                  top: '50%',
                  transform: 'translateY(-50%)',
                  padding: '0.2rem',
                  fontSize: '0.8rem',
                }}
              >
                <FaTimes />
              </button>
            )}
          </div>

          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
            {!showTrash && (
              <>
                <div
                  style={{
                    display: 'inline-flex',
                    border: '1px solid var(--glass-border)',
                    borderRadius: '6px',
                    overflow: 'hidden',
                  }}
                >
                  <button
                    type="button"
                    onClick={() => setViewMode('list')}
                    title="List View"
                    className={viewMode === 'list' ? 'btn-primary' : 'btn-secondary'}
                    style={{ borderRadius: 0, border: 'none', padding: '0.42rem 0.65rem' }}
                  >
                    <FaList />
                  </button>
                  <button
                    type="button"
                    onClick={() => setViewMode('grid')}
                    title="Grid View"
                    className={viewMode === 'grid' ? 'btn-primary' : 'btn-secondary'}
                    style={{ borderRadius: 0, border: 'none', padding: '0.42rem 0.65rem' }}
                  >
                    <FaThLarge />
                  </button>
                </div>

                <button
                  onClick={() => handleCreate(true)}
                  disabled={!canOperate()}
                  className="btn-secondary"
                  style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.42rem 0.8rem', opacity: !canOperate() ? 0.5 : 1 }}
                  title={!canOperate() ? 'Operator role required to create directory' : 'New Folder'}
                >
                  <FaFolderPlus />
                  <span>New Folder</span>
                </button>
                <button
                  onClick={() => handleCreate(false)}
                  disabled={!canOperate()}
                  className="btn-secondary"
                  style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.42rem 0.8rem', opacity: !canOperate() ? 0.5 : 1 }}
                  title={!canOperate() ? 'Operator role required to create file' : 'New File'}
                >
                  <FaFileMedical />
                  <span>New File</span>
                </button>
                <button
                  onClick={() => fileInputRef.current?.click()}
                  disabled={!canOperate()}
                  className="btn-primary"
                  style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.42rem 0.85rem', opacity: !canOperate() ? 0.5 : 1 }}
                  title={!canOperate() ? 'Operator role required to upload file' : 'Upload File'}
                >
                  <FaUpload />
                  <span>Upload</span>
                </button>
                <input
                  type="file"
                  ref={fileInputRef}
                  style={{ display: 'none' }}
                  multiple
                  onChange={handleUpload}
                  disabled={!canOperate()}
                />
              </>
            )}

            {showTrash && isAdmin() && (
              <button
                onClick={handleEmptyTrash}
                disabled={trashItems.length === 0}
                className="btn-primary danger"
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.4rem',
                  padding: '0.42rem 0.85rem',
                  opacity: trashItems.length === 0 ? 0.5 : 1,
                }}
              >
                <FaTrash />
                <span>Empty Trash</span>
              </button>
            )}

            <button
              onClick={() => {
                if (!isAdmin()) return;
                const next = !showTrash;
                setShowTrash(next);
                if (next) fetchTrash();
              }}
              disabled={!isAdmin()}
              className={showTrash ? 'btn-primary' : 'btn-secondary'}
              title={!isAdmin() ? 'Admin role required to access Trash Bin' : showTrash ? 'Back to Files' : 'Open Trash Bin'}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.45rem',
                padding: '0.42rem 0.85rem',
                opacity: !isAdmin() ? 0.5 : 1,
              }}
            >
              <FaTrashRestore />
              <span>{showTrash ? 'Back to Files' : 'Trash Bin'}</span>
              {isAdmin() && (
                <span
                  style={{
                    background: trashItems.length > 0 ? 'rgba(239, 68, 68, 0.25)' : 'rgba(255, 255, 255, 0.12)',
                    color: trashItems.length > 0 ? '#fca5a5' : 'var(--text-secondary)',
                    borderRadius: '999px',
                    padding: '0.05rem 0.45rem',
                    fontSize: '0.75rem',
                    fontWeight: 700,
                  }}
                >
                  {trashItems.length}
                </span>
              )}
            </button>
          </div>
        </div>
      </div>

      {/* Main Content Area */}
      {showTrash ? (
        <div className="glass-panel" style={{ overflow: 'hidden', minWidth: 0 }}>
          <div className="table-wrapper">
            <table style={{ width: '100%', borderCollapse: 'separate', borderSpacing: 0, textAlign: 'left' }}>
              <thead>
                <tr style={{ background: 'rgba(255,255,255,0.02)' }}>
                  <th style={{ padding: '0.9rem 1.2rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Name</th>
                  <th style={{ padding: '0.9rem 1.2rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Original Path</th>
                  <th style={{ padding: '0.9rem 1.2rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Size</th>
                  <th style={{ padding: '0.9rem 1.2rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Deleted</th>
                  <th style={{ padding: '0.9rem 1.2rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Auto-Purge</th>
                  <th style={{ padding: '0.9rem 1.2rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)', textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredTrash.map((item) => (
                  <tr key={item.id} className="table-row-hover">
                    <td style={{ padding: '0.8rem 1.2rem', display: 'flex', alignItems: 'center', gap: '0.7rem' }}>
                      {getFileIcon(item.name, item.is_dir)}
                      <span style={{ fontWeight: 500, color: 'var(--text-primary)' }}>{item.name}</span>
                    </td>
                    <td style={{ padding: '0.8rem 1.2rem', fontSize: '0.82rem', fontFamily: 'monospace', color: 'var(--text-secondary)', maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={item.original_path}>
                      {item.original_path}
                    </td>
                    <td style={{ padding: '0.8rem 1.2rem', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                      {formatBytes(item.size)}
                    </td>
                    <td style={{ padding: '0.8rem 1.2rem', fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                      {new Date(item.deleted_at * 1000).toLocaleString()}
                    </td>
                    <td style={{ padding: '0.8rem 1.2rem', fontSize: '0.82rem', color: '#fbbf24', fontWeight: 500 }}>
                      {formatDaysRemaining(item.expires_at)}
                    </td>
                    <td style={{ padding: '0.8rem 1.2rem', textAlign: 'right' }}>
                      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                        <button
                          onClick={() => handleRestoreTrash(item)}
                          className="btn-secondary"
                          title="Restore to original path"
                          style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', padding: '0.3rem 0.65rem', fontSize: '0.8rem' }}
                        >
                          <FaUndo />
                          <span>Restore</span>
                        </button>
                        <button
                          onClick={() => handleDeleteTrashPermanent(item)}
                          className="btn-text danger"
                          title="Delete Permanently"
                          style={{ padding: '0.3rem 0.5rem' }}
                        >
                          <FaTrash />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                {filteredTrash.length === 0 && !trashLoading && (
                  <tr>
                    <td colSpan={6} style={{ padding: '2.5rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                      {searchQuery ? 'No trashed items match your filter.' : 'Trash Bin is empty.'}
                    </td>
                  </tr>
                )}
                {trashLoading && (
                  <tr>
                    <td colSpan={6} style={{ padding: '2.5rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                      <FaSpinner className="animate-spin" style={{ marginRight: '0.5rem' }} /> Loading Trash Bin...
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : viewMode === 'list' ? (
        <div className="glass-panel" style={{ overflow: 'hidden', minWidth: 0 }}>
          <div className="table-wrapper">
            <table style={{ width: '100%', borderCollapse: 'separate', borderSpacing: 0, textAlign: 'left' }}>
              <thead>
                <tr style={{ background: 'rgba(255,255,255,0.02)' }}>
                  <th style={{ padding: '0.9rem 1.2rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Name</th>
                  <th style={{ padding: '0.9rem 1.2rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Size</th>
                  <th style={{ padding: '0.9rem 1.2rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Permissions</th>
                  <th style={{ padding: '0.9rem 1.2rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Modified</th>
                  <th style={{ padding: '0.9rem 1.2rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)', textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {currentPath !== '/' && (
                  <tr className="table-row-hover" style={{ cursor: 'pointer' }} onClick={navigateUp}>
                    <td style={{ padding: '0.8rem 1.2rem', display: 'flex', alignItems: 'center', gap: '0.75rem', color: 'var(--accent-color)' }}>
                      <FaArrowUp />
                      <span>..</span>
                    </td>
                    <td colSpan={4} style={{ padding: '0.8rem 1.2rem' }} />
                  </tr>
                )}
                {filteredFiles.map((file) => (
                  <tr key={file.path} className="table-row-hover">
                    <td
                      style={{ padding: '0.8rem 1.2rem', display: 'flex', alignItems: 'center', gap: '0.75rem', cursor: 'pointer' }}
                      onClick={() => (file.is_dir ? navigateTo(file.path) : handleEdit(file))}
                    >
                      {getFileIcon(file.name, file.is_dir)}
                      <span style={{ fontWeight: 500, color: file.is_dir ? 'var(--text-primary)' : 'var(--text-secondary)' }}>
                        {file.name}
                      </span>
                    </td>
                    <td style={{ padding: '0.8rem 1.2rem', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                      {file.is_dir ? '--' : formatBytes(file.size)}
                    </td>
                    <td style={{ padding: '0.8rem 1.2rem', fontSize: '0.85rem', fontFamily: 'monospace', color: 'var(--text-secondary)' }}>
                      {file.permissions}
                    </td>
                    <td style={{ padding: '0.8rem 1.2rem', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                      {file.modified_at}
                    </td>
                    <td style={{ padding: '0.8rem 1.2rem', textAlign: 'right' }}>
                      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                        {!file.is_dir && (
                          <button
                            onClick={() => handleDownload(file)}
                            className="btn-text"
                            title="Download"
                            style={{ padding: '0.3rem 0.5rem', color: 'var(--text-secondary)' }}
                          >
                            <FaDownload />
                          </button>
                        )}
                        {!file.is_dir && (
                          <button
                            onClick={() => handleEdit(file)}
                            disabled={!canOperate()}
                            className="btn-text"
                            title={!canOperate() ? 'Operator role required to edit file' : 'Edit'}
                            style={{ padding: '0.3rem 0.5rem', color: 'var(--accent-color)', opacity: !canOperate() ? 0.4 : 1 }}
                          >
                            <FaEdit />
                          </button>
                        )}
                        <button
                          onClick={() => handleDelete(file)}
                          disabled={!isAdmin()}
                          className="btn-text danger"
                          title={!isAdmin() ? 'Admin role required to move to Trash' : 'Move to Trash'}
                          style={{ padding: '0.3rem 0.5rem', opacity: !isAdmin() ? 0.4 : 1 }}
                        >
                          <FaTrash />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                {filteredFiles.length === 0 && !loading && (
                  <tr>
                    <td colSpan={5} style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                      {searchQuery ? 'No files match your filter.' : 'This directory is empty.'}
                    </td>
                  </tr>
                )}
                {loading && (
                  <tr>
                    <td colSpan={5} style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                      <FaSpinner className="animate-spin" style={{ marginRight: '0.5rem' }} /> Loading files...
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="glass-panel" style={{ padding: '1.25rem', minWidth: 0 }}>
          {loading ? (
            <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
              <FaSpinner className="animate-spin" style={{ marginRight: '0.5rem' }} /> Loading files...
            </div>
          ) : (
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fill, minmax(175px, 1fr))',
                gap: '0.85rem',
              }}
            >
              {currentPath !== '/' && (
                <button
                  type="button"
                  onClick={navigateUp}
                  className="glass-panel"
                  style={{
                    padding: '1rem',
                    display: 'flex',
                    flexDirection: 'column',
                    alignItems: 'center',
                    justifyContent: 'center',
                    gap: '0.5rem',
                    cursor: 'pointer',
                    color: 'var(--accent-color)',
                    background: 'rgba(255,255,255,0.02)',
                  }}
                >
                  <FaArrowUp style={{ fontSize: '1.5rem' }} />
                  <span style={{ fontSize: '0.85rem', fontWeight: 600 }}>.. (Up)</span>
                </button>
              )}
              {filteredFiles.map((file) => (
                <div
                  key={file.path}
                  className="glass-panel"
                  style={{
                    padding: '0.9rem',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.65rem',
                    background: 'rgba(255,255,255,0.02)',
                    justifyContent: 'space-between',
                  }}
                >
                  <div
                    onClick={() => (file.is_dir ? navigateTo(file.path) : handleEdit(file))}
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      alignItems: 'center',
                      gap: '0.5rem',
                      cursor: 'pointer',
                      textAlign: 'center',
                    }}
                  >
                    {getFileIcon(file.name, file.is_dir, '2rem')}
                    <span
                      style={{
                        fontSize: '0.85rem',
                        fontWeight: 500,
                        color: 'var(--text-primary)',
                        wordBreak: 'break-word',
                      }}
                    >
                      {file.name}
                    </span>
                    <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                      {file.is_dir ? 'Directory' : formatBytes(file.size)}
                    </span>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'center', gap: '0.4rem', borderTop: '1px solid var(--glass-border)', paddingTop: '0.45rem' }}>
                    {!file.is_dir && (
                      <button
                        onClick={() => handleDownload(file)}
                        className="btn-text"
                        title="Download"
                        style={{ padding: '0.25rem 0.4rem', color: 'var(--text-secondary)' }}
                      >
                        <FaDownload />
                      </button>
                    )}
                    {!file.is_dir && (
                      <button
                        onClick={() => handleEdit(file)}
                        disabled={!canOperate()}
                        className="btn-text"
                        title={!canOperate() ? 'Operator role required to edit file' : 'Edit'}
                        style={{ padding: '0.25rem 0.4rem', color: 'var(--accent-color)', opacity: !canOperate() ? 0.4 : 1 }}
                      >
                        <FaEdit />
                      </button>
                    )}
                    <button
                      onClick={() => handleDelete(file)}
                      disabled={!isAdmin()}
                      className="btn-text danger"
                      title={!isAdmin() ? 'Admin role required to move to Trash' : 'Move to Trash'}
                      style={{ padding: '0.25rem 0.4rem', opacity: !isAdmin() ? 0.4 : 1 }}
                    >
                      <FaTrash />
                    </button>
                  </div>
                </div>
              ))}
              {filteredFiles.length === 0 && (
                <div style={{ gridColumn: '1 / -1', padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                  {searchQuery ? 'No files match your filter.' : 'This directory is empty.'}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {createTarget && (
        <dialog
          ref={createDialogRef}
          className="korgan-modal"
          aria-labelledby={createTitleId}
          onCancel={(e) => {
            e.preventDefault();
            if (!creatingItem) setCreateTarget(null);
          }}
          onClick={(e) => {
            if (e.target === createDialogRef.current && !creatingItem) {
              setCreateTarget(null);
            }
          }}
          style={{ width: 'min(92vw, 420px)', padding: '1.5rem' }}
        >
          <h3 id={createTitleId} style={{ margin: '0 0 0.75rem 0', fontSize: '1.1rem', color: 'var(--text-primary)' }}>
            New {createTarget.isDir ? 'Folder' : 'File'}
          </h3>
          <p style={{ margin: '0 0 1rem 0', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
            Target directory: <code>{currentPath}</code>
          </p>
          <form onSubmit={submitCreate} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <input
              type="text"
              autoFocus
              required
              value={createName}
              onChange={(e) => setCreateName(e.target.value)}
              placeholder={createTarget.isDir ? 'folder-name' : 'filename.txt'}
              style={{ width: '100%', boxSizing: 'border-box' }}
            />
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setCreateTarget(null)}
                disabled={creatingItem}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn-primary"
                disabled={creatingItem || !createName.trim()}
              >
                {creatingItem ? 'Creating...' : 'Create'}
              </button>
            </div>
          </form>
        </dialog>
      )}
    </div>
  );
};

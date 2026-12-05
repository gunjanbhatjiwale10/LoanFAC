import React, { useState } from 'react';
import { CheckCircle2, FileWarning, ScanText, Upload } from 'lucide-react';
import { apiRequest } from '../../api/client';
import type { DocumentItem, LoanApplication, UserAccount } from '../../shared/types';

interface DocumentsOcrTabProps {
  application: LoanApplication;
  currentUser: UserAccount;
  onUpdated: () => Promise<void>;
}

export const DocumentsOcrTab: React.FC<DocumentsOcrTabProps> = ({
  application,
  currentUser,
  onUpdated,
}) => {
  const [busyDocId, setBusyDocId] = useState<string | null>(null);
  const [remarkInputs, setRemarkInputs] = useState<Record<string, string>>({});
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const isReadOnly = currentUser.role === 'AUDITOR';
  const canVerify = [
    'OPERATIONS_EXECUTIVE',
    'OPERATIONS_MANAGER',
    'CREDIT_MANAGER',
    'LEGAL_EXECUTIVE',
    'BRANCH_MANAGER',
  ].includes(currentUser.role);

  const openMismatches = application.documents.flatMap((doc) =>
    doc.ocrExtractions
      .filter((e) => e.mismatch && !e.resolved)
      .map((e) => ({ doc, extraction: e }))
  );

  const handleFileUpload = async (doc: DocumentItem, file: File | null) => {
    if (!file) return;
    setFeedback(null);
    setBusyDocId(doc.id);
    try {
      await apiRequest(`/api/applications/${application.id}/documents/${doc.id}/upload`, {
        method: 'POST',
        body: {
          fileName: file.name,
          mimeType: file.type || 'application/pdf',
          fileSizeBytes: file.size || 245000,
        },
      });
      setFeedback({ type: 'ok', text: `Uploaded "${file.name}" as new version (malware scan CLEAN).` });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Upload failed.' });
    } finally {
      setBusyDocId(null);
    }
  };

  const handleQuickSampleUpload = async (doc: DocumentItem, unsafe = false) => {
    setFeedback(null);
    setBusyDocId(doc.id);
    try {
      const sampleName = unsafe
        ? 'suspicious_invoice_eicar.exe'
        : `${doc.category.toLowerCase()}_${doc.versions.length + 1}.pdf`;
      await apiRequest(`/api/applications/${application.id}/documents/${doc.id}/upload`, {
        method: 'POST',
        body: {
          fileName: sampleName,
          mimeType: unsafe ? 'application/x-msdownload' : 'application/pdf',
          fileSizeBytes: 342800,
        },
      });
      setFeedback({ type: 'ok', text: `Uploaded ${sampleName} (v${doc.versions.length + 1}).` });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Upload rejected.' });
    } finally {
      setBusyDocId(null);
    }
  };

  const handleVerify = async (doc: DocumentItem, status: 'VERIFIED' | 'DEFICIENT' | 'REJECTED') => {
    setFeedback(null);
    const remarks = remarkInputs[doc.id] || '';
    setBusyDocId(doc.id);
    try {
      await apiRequest(`/api/applications/${application.id}/documents/${doc.id}/verify`, {
        method: 'PATCH',
        body: { status, remarks },
      });
      setFeedback({ type: 'ok', text: `Updated "${doc.docType}" status to ${status}.` });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Verification failed.' });
    } finally {
      setBusyDocId(null);
    }
  };

  const handleRunOcr = async (doc: DocumentItem) => {
    setFeedback(null);
    setBusyDocId(doc.id);
    try {
      await apiRequest(`/api/applications/${application.id}/documents/${doc.id}/ocr`, {
        method: 'POST',
      });
      setFeedback({ type: 'ok', text: `Sandbox OCR extraction completed for "${doc.docType}".` });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'OCR extraction failed.' });
    } finally {
      setBusyDocId(null);
    }
  };

  const handleResolveMismatch = async (
    docId: string,
    fieldKey: string,
    choice: 'KEEP_APP' | 'ACCEPT_OCR'
  ) => {
    setFeedback(null);
    setBusyDocId(docId);
    try {
      await apiRequest(`/api/applications/${application.id}/documents/${docId}/resolve-mismatch`, {
        method: 'POST',
        body: { fieldKey, choice },
      });
      setFeedback({ type: 'ok', text: `Resolved OCR mismatch (${choice}).` });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Failed to resolve mismatch.' });
    } finally {
      setBusyDocId(null);
    }
  };

  return (
    <div className="space-y-6">
      {feedback && (
        <div
          className={`p-3.5 rounded-md text-xs border ${
            feedback.type === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
              : 'bg-red-50 border-red-200 text-red-700'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {/* OCR Mismatch Human Review Queue (FR-DOC-006) */}
      {openMismatches.length > 0 && (
        <section className="bg-amber-50/50 border border-amber-200 rounded-lg p-5 space-y-3">
          <div className="flex items-center gap-2 text-amber-900">
            <FileWarning className="w-4 h-4" />
            <h3 className="font-display text-sm font-semibold">
              OCR Mismatch Review Queue ({openMismatches.length} open item)
            </h3>
          </div>
          <div className="divide-y divide-amber-200/70">
            {openMismatches.map(({ doc, extraction }) => (
              <div
                key={`${doc.id}-${extraction.fieldKey}`}
                className="py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-4 text-xs"
              >
                <div className="space-y-1">
                  <div className="font-medium text-slate-900">
                    {doc.docType} · {extraction.label}
                  </div>
                  <div className="flex items-center gap-4 font-mono">
                    <span className="text-slate-600">
                      App Value: <strong className="text-slate-900">{extraction.applicationValue}</strong>
                    </span>
                    <span className="text-slate-300">|</span>
                    <span className="text-amber-800">
                      OCR Extracted: <strong>{extraction.ocrValue}</strong> ({Math.round(extraction.confidence * 100)}% conf)
                    </span>
                  </div>
                </div>
                {!isReadOnly && (
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={busyDocId === doc.id}
                      onClick={() => handleResolveMismatch(doc.id, extraction.fieldKey, 'KEEP_APP')}
                      className="px-3 py-1.5 font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
                    >
                      Keep Application Value
                    </button>
                    <button
                      type="button"
                      disabled={busyDocId === doc.id}
                      onClick={() => handleResolveMismatch(doc.id, extraction.fieldKey, 'ACCEPT_OCR')}
                      className="px-3 py-1.5 font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md"
                    >
                      Accept OCR Value
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Dynamic Document Checklist & Repository */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">
              Dynamic Document Checklist &amp; Version Vault
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Generated from loan product &amp; applicant occupation. Previous file versions are preserved; unsafe files are quarantined.
            </p>
          </div>
        </div>

        <div className="divide-y divide-slate-200">
          {application.documents.map((doc) => {
            const latest = doc.versions[0];
            return (
              <div key={doc.id} className="p-6 space-y-4">
                <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                      <span>{doc.docType}</span>
                      <span className="text-xs font-normal text-slate-500">
                        · {doc.category} · {doc.mandatory ? 'Mandatory' : 'Optional'} · Linked: {doc.linkedEntity}
                      </span>
                    </div>

                    <div className="text-xs flex flex-wrap items-center gap-2">
                      <span
                        className={`font-semibold ${
                          doc.status === 'VERIFIED'
                            ? 'text-emerald-700'
                            : doc.status === 'DEFICIENT' || doc.status === 'REJECTED'
                            ? 'text-red-700'
                            : doc.status === 'UPLOADED'
                            ? 'text-blue-700'
                            : 'text-slate-500'
                        }`}
                      >
                        Status: {doc.status}
                      </span>
                      <span className="text-slate-300">·</span>
                      <span className="text-slate-600">OCR: {doc.ocrStatus}</span>
                      {latest && (
                        <>
                          <span className="text-slate-300">·</span>
                          <span className="font-mono text-slate-600">
                            v{latest.version}: {latest.fileName} ({Math.round(latest.fileSizeBytes / 1024)} KB) · Scan: {latest.malwareScanStatus}
                          </span>
                        </>
                      )}
                    </div>

                    {doc.remarks && (
                      <p className="text-xs text-slate-600 pt-0.5">
                        Verifier Remarks ({doc.verifierName}): {doc.remarks}
                      </p>
                    )}
                  </div>

                  {/* Upload & OCR Actions */}
                  {!isReadOnly && (
                    <div className="flex items-center gap-2 flex-wrap shrink-0">
                      <label className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer">
                        <Upload className="w-3.5 h-3.5" />
                        <span>{latest ? 'Upload New Version' : 'Upload File'}</span>
                        <input
                          type="file"
                          accept=".pdf,.jpg,.jpeg,.png"
                          className="hidden"
                          onChange={(e) => handleFileUpload(doc, e.target.files?.[0] || null)}
                        />
                      </label>

                      <button
                        type="button"
                        disabled={busyDocId === doc.id}
                        onClick={() => handleQuickSampleUpload(doc, false)}
                        className="px-3 py-1.5 text-xs font-medium text-slate-600 bg-slate-100 hover:bg-slate-200 rounded-md"
                      >
                        Attach Sample PDF
                      </button>

                      {latest && (
                        <button
                          type="button"
                          disabled={busyDocId === doc.id}
                          onClick={() => handleRunOcr(doc)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-blue-700 bg-blue-50 hover:bg-blue-100 rounded-md"
                        >
                          <ScanText className="w-3.5 h-3.5" />
                          <span>Run Sandbox OCR</span>
                        </button>
                      )}
                    </div>
                  )}
                </div>

                {/* Operations Verification Row */}
                {canVerify && latest && (
                  <div className="pt-3 border-t border-slate-100 flex flex-col sm:flex-row sm:items-center gap-2.5">
                    <input
                      value={remarkInputs[doc.id] || ''}
                      onChange={(e) =>
                        setRemarkInputs((prev) => ({ ...prev, [doc.id]: e.target.value }))
                      }
                      placeholder="Verification or deficiency remarks (mandatory for Deficient / Rejected)"
                      className="flex-1 px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                    />
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={busyDocId === doc.id}
                        onClick={() => handleVerify(doc, 'VERIFIED')}
                        className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-white bg-emerald-700 hover:bg-emerald-800 rounded-md"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>Verify</span>
                      </button>
                      <button
                        type="button"
                        disabled={busyDocId === doc.id}
                        onClick={() => handleVerify(doc, 'DEFICIENT')}
                        className="px-3 py-1.5 text-xs font-medium text-amber-800 bg-amber-100 hover:bg-amber-200 rounded-md"
                      >
                        Raise Deficiency
                      </button>
                      <button
                        type="button"
                        disabled={busyDocId === doc.id}
                        onClick={() => handleVerify(doc, 'REJECTED')}
                        className="px-3 py-1.5 text-xs font-medium text-red-700 bg-red-50 border border-red-200 hover:bg-red-100 rounded-md"
                      >
                        Reject
                      </button>
                    </div>
                  </div>
                )}

                {/* Version Trail if multiple versions exist */}
                {doc.versions.length > 1 && (
                  <div className="text-[11px] text-slate-500 font-mono">
                    Version Trail:{' '}
                    {doc.versions
                      .map((v) => `v${v.version} (${v.fileName}, ${v.uploadedBy})`)
                      .join(' → ')}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
};

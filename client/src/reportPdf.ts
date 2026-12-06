import { jsPDF } from "jspdf";

export type ReportInventoryItem = {
  id: string;
  category: string;
  service: string;
  purpose: string;
  shared: boolean;
  protection: string;
  createdAt: string;
};

export type ReportAssessment = {
  id: string;
  score: number;
  level: string;
  createdAt: string;
  factors: { name: string; score: number; explanation: string }[];
  recommendations: string[];
};

export type PdfReportInput = {
  profile?: {
    name: string;
    email: string;
    workspace: string;
  };
  privacyHealth: number;
  latestRisk: number;
  latestLevel: string;
  assessment: ReportAssessment | null;
  scanHistory?: { score: number; level: string; createdAt: string }[];
  openAlertsCount?: number;
  inventory: (ReportInventoryItem & { encrypted?: boolean })[];
  recommendations: string[];
  completedSteps: string[];
};

export function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.rel = "noopener";
  link.style.display = "none";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 2000);
}

export function downloadPrivacyPdfReport(input: PdfReportInput) {
  const doc = new jsPDF({ orientation: "portrait", unit: "mm", format: "a4" });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 16;
  const contentWidth = pageWidth - margin * 2;
  let y = 0;

  const ensureSpace = (needed: number) => {
    if (y + needed > pageHeight - 20) {
      doc.addPage();
      y = 18;
    }
  };

  // Top Header Banner
  doc.setFillColor(12, 20, 34);
  doc.rect(0, 0, pageWidth, 34, "F");
  doc.setFillColor(45, 212, 191);
  doc.rect(0, 34, pageWidth, 1.5, "F");

  doc.setTextColor(248, 250, 252);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(18);
  doc.text("PrivacyShield", margin, 15);

  doc.setFont("helvetica", "normal");
  doc.setFontSize(10);
  doc.setTextColor(148, 163, 184);
  doc.text("Personal AI Security & Privacy Posture Report", margin, 22);

  const profilePart = input.profile?.name
    ? `${input.profile.name} (${input.profile.workspace})  •  `
    : "";
  const generatedLabel = `${profilePart}Generated: ${new Date().toLocaleString()}`;
  doc.setFontSize(9);
  doc.text(generatedLabel, margin, 29);

  y = 44;

  // Summary KPI Cards (4 across)
  const sharedCount = input.inventory.filter(item => item.shared).length;
  const reviewCount = input.inventory.filter(item =>
    /not reviewed|permission review needed/i.test(item.protection)
  ).length;
  const openAlerts = input.openAlertsCount ?? 0;

  const kpis = [
    { label: "Privacy Score", value: `${input.privacyHealth}/100`, sub: `${input.latestLevel} risk` },
    { label: "Risk Index", value: `${input.latestRisk}/100`, sub: input.assessment ? "Latest scan" : "Default estimate" },
    { label: "Vault Records", value: String(input.inventory.length), sub: `${sharedCount} shared` },
    { label: "Open Alerts", value: String(openAlerts + reviewCount), sub: `${openAlerts} security · ${reviewCount} review` }
  ];

  const cardGap = 4;
  const cardWidth = (contentWidth - cardGap * 3) / 4;
  const cardHeight = 22;

  kpis.forEach((kpi, idx) => {
    const x = margin + idx * (cardWidth + cardGap);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(226, 232, 240);
    doc.roundedRect(x, y, cardWidth, cardHeight, 2.5, 2.5, "FD");

    doc.setFont("helvetica", "normal");
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    doc.text(kpi.label, x + 3, y + 6);

    doc.setFont("helvetica", "bold");
    doc.setFontSize(13);
    doc.setTextColor(15, 23, 42);
    doc.text(kpi.value, x + 3, y + 13.5);

    doc.setFont("helvetica", "normal");
    doc.setFontSize(7.5);
    doc.setTextColor(71, 85, 105);
    doc.text(kpi.sub, x + 3, y + 19);
  });

  y += cardHeight + 10;

  // Visual Charts Row (Side-by-Side: Risk Trend Line Chart + Category Breakdown Bar Chart)
  ensureSpace(52);
  const chartGap = 6;
  const chartW = (contentWidth - chartGap) / 2;
  const chartH = 44;

  // Left Chart: Historical Risk Trend
  doc.setFillColor(248, 250, 252);
  doc.setDrawColor(226, 232, 240);
  doc.roundedRect(margin, y, chartW, chartH, 2.5, 2.5, "FD");
  doc.setFont("helvetica", "bold");
  doc.setFontSize(9);
  doc.setTextColor(15, 23, 42);
  doc.text("Privacy Risk Trend (0-100)", margin + 4, y + 6);

  const hist = (input.scanHistory && input.scanHistory.length > 0
    ? [...input.scanHistory].sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt)).slice(-6)
    : [{ score: input.latestRisk, level: input.latestLevel, createdAt: new Date().toISOString() }]
  );
  const plotX = margin + 8;
  const plotY = y + 11;
  const plotW = chartW - 14;
  const plotH = 24;

  doc.setDrawColor(226, 232, 240);
  [0, 50, 100].forEach(val => {
    const gy = plotY + plotH - (val / 100) * plotH;
    doc.line(plotX, gy, plotX + plotW, gy);
  });

  const stepX = hist.length > 1 ? plotW / (hist.length - 1) : 0;
  doc.setDrawColor(20, 184, 166);
  doc.setLineWidth(0.7);
  hist.forEach((pt, idx) => {
    const cx = hist.length === 1 ? plotX + plotW / 2 : plotX + idx * stepX;
    const cy = plotY + plotH - (Math.max(0, Math.min(100, pt.score)) / 100) * plotH;
    if (idx > 0) {
      const px = plotX + (idx - 1) * stepX;
      const py = plotY + plotH - (Math.max(0, Math.min(100, hist[idx - 1].score)) / 100) * plotH;
      doc.line(px, py, cx, cy);
    }
    doc.setFillColor(20, 184, 166);
    doc.circle(cx, cy, 1.3, "F");
    doc.setFont("helvetica", "normal");
    doc.setFontSize(6.5);
    doc.setTextColor(71, 85, 105);
    doc.text(String(pt.score), cx, cy - 2.2, { align: "center" });
    doc.text(`S${idx + 1}`, cx, plotY + plotH + 4.5, { align: "center" });
  });
  doc.setLineWidth(0.2);

  // Right Chart: Vault Category Distribution
  const rightX = margin + chartW + chartGap;
  doc.setFillColor(248, 250, 252);
  doc.setDrawColor(226, 232, 240);
  doc.roundedRect(rightX, y, chartW, chartH, 2.5, 2.5, "FD");
  doc.setFont("helvetica", "bold");
  doc.setFontSize(9);
  doc.setTextColor(15, 23, 42);
  doc.text("Vault Exposure by Category", rightX + 4, y + 6);

  const catCounts = new Map<string, number>();
  input.inventory.forEach(item => {
    catCounts.set(item.category, (catCounts.get(item.category) || 0) + 1);
  });
  const topCats = Array.from(catCounts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 4);
  const maxCat = Math.max(1, ...topCats.map(c => c[1]));
  if (topCats.length === 0) {
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    doc.text("No vault records yet.", rightX + 4, y + 18);
  } else {
    topCats.forEach(([cat, count], idx) => {
      const barY = y + 12 + idx * 7.5;
      doc.setFont("helvetica", "normal");
      doc.setFontSize(7);
      doc.setTextColor(51, 65, 85);
      doc.text(cat.slice(0, 22), rightX + 4, barY);
      doc.text(String(count), rightX + chartW - 4, barY, { align: "right" });
      doc.setFillColor(226, 232, 240);
      doc.roundedRect(rightX + 4, barY + 1.3, chartW - 8, 2.2, 1, 1, "F");
      doc.setFillColor(46, 125, 225);
      doc.roundedRect(rightX + 4, barY + 1.3, Math.max(3, (count / maxCat) * (chartW - 8)), 2.2, 1, 1, "F");
    });
  }

  y += chartH + 10;

  // Risk Factors Section
  const factors = input.assessment?.factors ?? [
    { name: "Sharing exposure", score: 45, explanation: "Some sample records are marked as shared." },
    { name: "Protection control gaps", score: 35, explanation: "Review MFA and account protection settings." },
    { name: "Purpose clarity", score: 30, explanation: "Check whether each data-sharing purpose is necessary." }
  ];

  ensureSpace(16);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text("Risk Factor Breakdown", margin, y);
  y += 6;

  for (const factor of factors) {
    const descLines = doc.splitTextToSize(factor.explanation, contentWidth - 4);
    const blockHeight = 11 + descLines.length * 4.2;
    ensureSpace(blockHeight + 3);

    doc.setFont("helvetica", "bold");
    doc.setFontSize(9.5);
    doc.setTextColor(30, 41, 59);
    doc.text(factor.name, margin, y);

    doc.setFont("helvetica", "bold");
    doc.text(`${factor.score}/100`, pageWidth - margin, y, { align: "right" });

    y += 2.5;
    doc.setFillColor(226, 232, 240);
    doc.roundedRect(margin, y, contentWidth, 2.4, 1.2, 1.2, "F");

    const fillWidth = Math.max(2, (Math.min(100, Math.max(0, factor.score)) / 100) * contentWidth);
    if (factor.score >= 70) {
      doc.setFillColor(239, 68, 68);
    } else if (factor.score >= 45) {
      doc.setFillColor(245, 158, 11);
    } else {
      doc.setFillColor(20, 184, 166);
    }
    doc.roundedRect(margin, y, fillWidth, 2.4, 1.2, 1.2, "F");

    y += 6;
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8.5);
    doc.setTextColor(71, 85, 105);
    doc.text(descLines, margin, y);
    y += descLines.length * 4.2 + 3.5;
  }

  y += 4;

  // Recommended Actions Section
  ensureSpace(16);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text("Recommended Privacy Actions", margin, y);
  y += 6;

  input.recommendations.forEach((rec, index) => {
    const isDone = input.completedSteps.includes(rec);
    const statusLabel = isDone ? "[Done]" : `[${index + 1}]`;
    const wrapped = doc.splitTextToSize(`${statusLabel} ${rec}`, contentWidth - 4);
    ensureSpace(wrapped.length * 4.5 + 3);

    doc.setFont("helvetica", isDone ? "normal" : "bold");
    doc.setFontSize(9);
    doc.setTextColor(isDone ? 100 : 30, isDone ? 116 : 41, isDone ? 139 : 59);
    doc.text(wrapped, margin + 2, y);
    y += wrapped.length * 4.5 + 2;
  });

  y += 5;

  // Data Vault Inventory Section
  ensureSpace(18);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text(`Data Vault Inventory (${input.inventory.length})`, margin, y);
  y += 6;

  if (input.inventory.length === 0) {
    doc.setFont("helvetica", "normal");
    doc.setFontSize(9);
    doc.setTextColor(100, 116, 139);
    doc.text("No vault records currently saved.", margin, y);
    y += 8;
  } else {
    input.inventory.forEach((item, idx) => {
      const safePurpose = item.encrypted || item.purpose.startsWith("enc:v1:")
        ? "[Protected with AES-256-GCM Field Encryption]"
        : item.purpose;
      const purposeLines = doc.splitTextToSize(`Purpose: ${safePurpose}`, contentWidth - 8);
      const rowHeight = 13 + purposeLines.length * 4;
      ensureSpace(rowHeight + 3);

      doc.setFillColor(idx % 2 === 0 ? 248 : 255, idx % 2 === 0 ? 250 : 255, idx % 2 === 0 ? 252 : 255);
      doc.setDrawColor(226, 232, 240);
      doc.roundedRect(margin, y, contentWidth, rowHeight, 2, 2, "FD");

      doc.setFont("helvetica", "bold");
      doc.setFontSize(9.5);
      doc.setTextColor(15, 23, 42);
      doc.text(item.service, margin + 4, y + 5.5);

      const badgeText = item.shared ? "Shared" : "Private";
      doc.setFont("helvetica", "bold");
      doc.setFontSize(8);
      doc.setTextColor(item.shared ? 180 : 15, item.shared ? 83 : 118, item.shared ? 9 : 110);
      doc.text(badgeText, pageWidth - margin - 4, y + 5.5, { align: "right" });

      doc.setFont("helvetica", "normal");
      doc.setFontSize(8);
      doc.setTextColor(71, 85, 105);
      doc.text(`${item.category}  |  Protection: ${item.protection}`, margin + 4, y + 10);

      doc.setFontSize(8);
      doc.setTextColor(100, 116, 139);
      doc.text(purposeLines, margin + 4, y + 14.2);

      y += rowHeight + 2.5;
    });
  }

  // Page footers
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setDrawColor(226, 232, 240);
    doc.line(margin, pageHeight - 14, pageWidth - margin, pageHeight - 14);

    doc.setFont("helvetica", "normal");
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(
      "Educational privacy summary generated by PrivacyShield. Use synthetic entries only.",
      margin,
      pageHeight - 9
    );
    doc.text(`Page ${p} of ${totalPages}`, pageWidth - margin, pageHeight - 9, { align: "right" });
  }

  const filename = `privacyshield-report-${new Date().toISOString().slice(0, 10)}.pdf`;
  const pdfBlob = doc.output("blob");
  triggerBlobDownload(pdfBlob, filename);
}

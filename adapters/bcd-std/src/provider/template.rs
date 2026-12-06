//! Original MPL fixed layout; user data is text, never TeX instructions.
use super::{Cause, Limits, RenderRequest};

struct Text {
    text: String,
    maximum: usize,
}
impl Text {
    fn add(&mut self, text: &str) -> Result<(), Cause> {
        let total = self
            .text
            .len()
            .checked_add(text.len())
            .ok_or(Cause::Limit)?;
        if total > self.maximum {
            return Err(Cause::Limit);
        }
        self.text
            .try_reserve_exact(text.len())
            .map_err(|_| Cause::Limit)?;
        if self.text.capacity() > self.maximum {
            return Err(Cause::Limit);
        }
        self.text.push_str(text);
        Ok(())
    }
    fn literal(&mut self, text: &str) -> Result<(), Cause> {
        for c in text.chars() {
            match c {
                '\\' => self.add("\\textbackslash{}")?,
                '{' => self.add("\\{")?,
                '}' => self.add("\\}")?,
                '$' => self.add("\\$")?,
                '%' => self.add("\\%")?,
                '&' => self.add("\\&")?,
                '#' => self.add("\\#")?,
                '_' => self.add("\\_")?,
                '~' => self.add("\\textasciitilde{}")?,
                '^' => self.add("\\textasciicircum{}")?,
                '\r' | '\n' | '\t' => self.add(" ")?,
                c if c.is_control() => return Err(Cause::Input),
                c => self.add(c.encode_utf8(&mut [0; 4]))?,
            }
            if !matches!(c, ' ' | '\r' | '\n' | '\t') {
                // Break only after the complete UTF-8 display character or its
                // complete fixed TeX escape. The raw URI/QR path never uses
                // this renderer. Oversized wrapped text hits the height gate.
                self.add("\\allowbreak{}")?;
            }
        }
        Ok(())
    }
    fn line(&mut self, label: &str, text: &str) -> Result<(), Cause> {
        if text.is_empty() {
            return Ok(());
        }
        self.add("\\noindent\\textbf{")?;
        self.add(label)?;
        self.add("} ")?;
        self.literal(text)?;
        self.add("\\par\n")
    }
}
fn validate(request: &RenderRequest, limits: Limits) -> Result<(), Cause> {
    let mut retained = request
        .uri
        .capacity()
        .checked_add(request.fingerprint.capacity())
        .ok_or(Cause::Limit)?;
    for text in request.fields.iter().chain([&request.fingerprint]) {
        if text.len() > limits.field_bytes {
            return Err(Cause::Limit);
        }
    }
    for text in &request.fields {
        retained = retained.checked_add(text.capacity()).ok_or(Cause::Limit)?;
    }
    if retained > limits.request_bytes || !request.uri.starts_with("gnunet://gns/") {
        return Err(Cause::Input);
    }
    if request.uri.chars().any(char::is_control) {
        return Err(Cause::Input);
    }
    Ok(())
}
/// readline assigns ordinary byte-token catcodes. The file's final sentinel
/// protects original trailing spaces; only that one final token is removed.
/// No URI byte is inserted as executable document source or percent-decoded.
fn qr(text: &mut Text, height: &str) -> Result<(), Cause> {
    text.add("\\newread\\BCDfile\n\\openin\\BCDfile=uri.txt\n\\endlinechar=-1\n\\readline\\BCDfile to\\BCDline\n\\endlinechar=13\n\\closein\\BCDfile\n\\ExplSyntaxOn\n\\tl_new:N \\l_bcd_uri_tl\n\\tl_set:Nx \\l_bcd_uri_tl { \\exp_args:No \\str_range:nnn { \\BCDline } {1} {-2} }\n\\cs_new_protected:Npn \\bcd_qr:n #1 { ")?;
    text.add("\\qrcode[height=")?;
    text.add(height)?;
    text.add(",padding,level=Q]{#1}")?;
    text.add(" }\n\\exp_args:NV \\bcd_qr:n \\l_bcd_uri_tl\n\\ExplSyntaxOff\n")
}

fn card(text: &mut Text, request: &RenderRequest) -> Result<(), Cause> {
    const LABELS: [&str; 13] = [
        "Prefix:",
        "Name:",
        "Suffix:",
        "Street:",
        "City:",
        "Phone:",
        "Fax:",
        "Email:",
        "Homepage:",
        "Organization:",
        "Department:",
        "Subdepartment:",
        "Job title:",
    ];

    text.add(include_str!("template/sheet.tex"))?;
    text.add("\\begin{document}\n\\begin{lrbox}{\\BCDcontent}\\begin{minipage}{\\BCDcontentwidth}\n\\noindent\\fontsize{7}{8}\\selectfont\n\\begin{minipage}[t]{\\BCDcolumn}\\vspace{0pt}\\raggedright\n")?;
    for index in [0, 1, 2, 12] {
        text.line(LABELS[index], &request.fields[index])?;
    }
    if request.full {
        qr(text, "20mm")?;
    } else {
        for index in [7, 8] {
            text.line(LABELS[index], &request.fields[index])?;
        }
    }
    text.add(
        "\\end{minipage}\\hfill\\begin{minipage}[t]{\\BCDcolumn}\\vspace{0pt}\\raggedright\n",
    )?;
    if request.full {
        for index in [9, 10, 11, 3, 4, 5, 6, 7, 8] {
            text.line(LABELS[index], &request.fields[index])?;
        }
        text.line("GPG fingerprint:", &request.fingerprint)?;
    } else {
        qr(text, "24.2mm")?;
    }
    text.add("\\end{minipage}\\end{minipage}\\end{lrbox}\n")?;
    // The official simple sheet has cutting lines; full cards have no frame.
    text.add(if request.full {
        "\\BCDsheet{0pt}\n"
    } else {
        "\\BCDsheet{0.2pt}\n"
    })
}

pub(super) fn build(request: &RenderRequest, limits: Limits) -> Result<String, Cause> {
    validate(request, limits)?;
    let mut text = Text {
        text: String::new(),
        maximum: limits.tex_bytes,
    };
    text.add("\\documentclass{article}\n\\usepackage[utf8]{inputenc}\n\\usepackage[T1]{fontenc}\n\\usepackage[final,nolinks,forget]{qrcode}\n\\pagestyle{empty}\n")?;
    if request.png {
        text.add("\\pdfpagewidth=140mm\n\\pdfpageheight=140mm\n\\hoffset=-1in\n\\voffset=-1in\n\\oddsidemargin=5mm\n\\topmargin=5mm\n\\headheight=0pt\n\\headsep=0pt\n\\topskip=0pt\n\\textwidth=130mm\n\\textheight=130mm\n\\parindent=0pt\n\\begin{document}\n")?;
        qr(&mut text, "100mm")?;
    } else {
        card(&mut text, request)?;
    }
    text.add("\\end{document}\n")?;
    Ok(text.text)
}

"""Render the accompanying manuscript with ReportLab and python-docx."""
from pathlib import Path
from xml.sax.saxutils import escape
from docx import Document
from docx.oxml.table import CT_Tbl
from docx.oxml.text.paragraph import CT_P
from docx.table import Table as DocTable
from docx.text.paragraph import Paragraph as DocPara
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Table, TableStyle
import sys
doc=Document(sys.argv[1])
for name,file in [('Body','DejaVuSerif.ttf'),('Head','DejaVuSans-Bold.ttf')]:
    pdfmetrics.registerFont(TTFont(name,'/usr/share/fonts/truetype/dejavu/'+file))
story=[]
for elem in doc.element.body.iterchildren():
    if isinstance(elem,CT_P):
        para=DocPara(elem,doc); name=para.style.name
        content=''.join(elem.xpath('.//w:t/text()'))
        if not content.strip():continue
        head=name in ('Title','Heading 1','Subtitle')
        size={'Title':21,'Heading 1':14,'Subtitle':12}.get(name,10)
        style=ParagraphStyle(name,fontName='Head' if head else 'Body',fontSize=size,leading=size*1.43,spaceBefore=9 if head else 0,spaceAfter=6,keepWithNext=head or content.startswith(('Table 1.','Table 2.','Table 3.','Table 4.')))
        story.append(Paragraph(escape(content),style))
    elif isinstance(elem,CT_Tbl):
        rows=[[c.text for c in r.cells] for r in DocTable(elem,doc).rows]
        t=Table(rows,repeatRows=1,hAlign='LEFT')
        t.setStyle(TableStyle([('FONTNAME',(0,0),(-1,-1),'Body'),('FONTNAME',(0,0),(-1,0),'Head'),('ALIGN',(1,0),(-1,-1),'RIGHT'),('FONTSIZE',(0,0),(-1,-1),9),('LINEBELOW',(0,0),(-1,0),.7,colors.grey),('BOTTOMPADDING',(0,0),(-1,-1),4)]));story.append(t)
def footer(canvas,doc):
    canvas.setFont('Body',9);canvas.drawRightString(A4[0]-53,32,str(doc.page))
pdf=SimpleDocTemplate('FCR029-paper.pdf',pagesize=A4,leftMargin=53,rightMargin=53,topMargin=46,bottomMargin=48,title='Authenticated opening of large records in FCR-029',author='SPOTFRAMECORE')
pdf.build(story,onFirstPage=footer,onLaterPages=footer)

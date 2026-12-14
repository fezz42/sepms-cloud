import {randomBytes, createCipheriv,createDecipheriv,hkdfSync} from 'node:crypto';
export const MAX_FILE=3*1024*1024;
export const MIME={pdf:'application/pdf',docx:'application/vnd.openxmlformats-officedocument.wordprocessingml.document'};
export function validateFile(name,bytes){
 if(typeof name!=='string'||name.length>200||/[\x00-\x1f\x7f/\\]/.test(name)||!Buffer.isBuffer(bytes)||!bytes.length||bytes.length>MAX_FILE) throw Error('Choose a file up to 3 MiB with a valid filename.');
 const ext=name.split('.').pop().toLowerCase();
 if(ext==='pdf'&&bytes.subarray(0,5).toString()==='%PDF-'&&bytes.subarray(-1024).includes(Buffer.from('%%EOF')))return MIME.pdf;
 if(ext==='docx'&&isDocx(bytes))return MIME.docx;
 throw Error('Only structurally valid PDF and DOCX files are accepted.');
}
// Check ZIP central directory without decompressing untrusted content. Not malware scanning.
function isDocx(b){
 if(b.length<22||b.readUInt32LE(0)!==0x04034b50)return false;
 let end=-1; for(let i=b.length-22;i>=Math.max(0,b.length-65557);i--)if(b.readUInt32LE(i)===0x06054b50&&i+22+b.readUInt16LE(i+20)===b.length){end=i;break;}
 if(end<0||b.readUInt16LE(end+4)||b.readUInt16LE(end+6))return false;
 let n=b.readUInt16LE(end+10), p=b.readUInt32LE(end+16), total=0;const names=new Set();
 if(n>2000||p+b.readUInt32LE(end+12)!==end)return false;
 for(let i=0;i<n;i++){
  if(p+46>end||b.readUInt32LE(p)!==0x02014b50)return false;
  let len=b.readUInt16LE(p+28),extra=b.readUInt16LE(p+30),comment=b.readUInt16LE(p+32),flags=b.readUInt16LE(p+8),size=b.readUInt32LE(p+24),packed=b.readUInt32LE(p+20),off=b.readUInt32LE(p+42);
  if(p+46+len+extra+comment>end||flags&1||off+30>end||b.readUInt32LE(off)!==0x04034b50||off+30+b.readUInt16LE(off+26)+b.readUInt16LE(off+28)+packed>end)return false;
  total+=size;if(total>50*1024*1024)return false;
  let name=b.toString('utf8',p+46,p+46+len);if(name.includes('..')||name.startsWith('/')||name.includes('\\')||/vbaProject|\.exe$/i.test(name)||names.has(name))return false;
  names.add(name);p+=46+len+extra+comment;
 }
 return p===end&&names.has('[Content_Types].xml')&&names.has('_rels/.rels')&&names.has('word/document.xml');
}
function derive(master,salt){if(!/^[0-9a-f]{64}$/i.test(master||''))throw Error('Encryption configuration missing.');return Buffer.from(hkdfSync('sha256',Buffer.from(master,'hex'),salt,Buffer.from('SEPMS/v2/file'),32));}
export function encrypt(bytes,master,id){const salt=randomBytes(16),iv=randomBytes(12),c=createCipheriv('aes-256-gcm',derive(master,salt),iv);c.setAAD(Buffer.from(id));const encrypted=Buffer.concat([c.update(bytes),c.final()]);return Buffer.concat([Buffer.from('SEP2'),salt,iv,c.getAuthTag(),encrypted]);}
export function decrypt(bytes,master,id){if(bytes.length<48||bytes.subarray(0,4).toString()!=='SEP2')throw Error('Invalid encrypted file.');const d=createDecipheriv('aes-256-gcm',derive(master,bytes.subarray(4,20)),bytes.subarray(20,32));d.setAAD(Buffer.from(id));d.setAuthTag(bytes.subarray(32,48));return Buffer.concat([d.update(bytes.subarray(48)),d.final()]);}
export function canRead(u,p){return u.registration==='approved'&&u.status==='active'&&((u.role==='Lecturer'&&p.lecturer_id===u.id)||(u.role==='Moderator'&&p.moderator_id===u.id)||(u.role==='HOD'&&p.college===u.college&&['Pending HOD Review','Approved','Rejected by HOD'].includes(p.status))||(u.role==='Admin'&&p.status==='Approved'));}

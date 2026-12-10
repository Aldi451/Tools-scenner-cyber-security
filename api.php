<?php
declare(strict_types=1);
@ini_set('display_errors','0'); error_reporting(0);
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');
@set_time_limit(40);

$CFG = [];
$configPath = __DIR__.'/config.php';
if (is_file($configPath)) {
  $loaded = require $configPath;
  if (is_array($loaded)) $CFG = $loaded;
}
const DATA_DIR = __DIR__.'/data';
define('UA','SecScanLite/1.0 (+authorized self-assessment)');
@mkdir(DATA_DIR,0755,true);

const G1='I. Perimeter, Ingress & Transport';
const G2='II. Application Boundary & Session';
const G3A='III-A. EASM · Port Terbuka';
const G3B='III-B. EASM · Subdomain & Takeover';
const G4='IV. Atomic Probes (Non-Destruktif)';
const G5='V. Kriptografi, DNS & Governance';

/* ───────────── util ───────────── */
function out($d,int $c=200){ http_response_code($c); echo json_encode($d,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES); exit; }
function R(string $id,string $title,string $grp,string $st,string $detail,float $w=1.0,string $ttp='',string $fix=''):array{
  return compact('id','title','grp','st','detail','w','ttp','fix');
}
function cip():string{ return $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0'; }
function rl(string $key,int $max,int $win):bool{
  $f=DATA_DIR.'/rl_'.md5($key).'.json'; $now=time(); $a=[];
  if(is_file($f)) $a=json_decode((string)@file_get_contents($f),true)?:[];
  $a=array_values(array_filter($a,fn($t)=>$t>$now-$win));
  if(count($a)>=$max) return false;
  $a[]=$now; @file_put_contents($f,json_encode($a),LOCK_EX); return true;
}
function norm_domain(string $s):?string{
  $s=strtolower(trim($s)); $s=preg_replace('#^https?://#','',$s);
  $s=preg_split('#[/?\#:]#',$s)[0]; $s=rtrim($s,'.');
  if(!preg_match('/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/',$s)) return null;
  return $s;
}
function tok(string $d):string{ global $CFG; return substr(hash_hmac('sha256','own|'.$d,$CFG['secret']),0,24); }
function mk_ticket(string $d):string{
  global $CFG; $p=rtrim(strtr(base64_encode(json_encode(['d'=>$d,'e'=>time()+3600])),'+/','-_'),'=');
  return $p.'.'.hash_hmac('sha256',$p,$CFG['secret']);
}
function chk_ticket(string $t):?string{
  global $CFG; $x=explode('.',$t); if(count($x)!==2) return null;
  if(!hash_equals(hash_hmac('sha256',$x[0],$CFG['secret']),$x[1])) return null;
  $j=json_decode((string)base64_decode(strtr($x[0],'-_','+/')),true);
  return (is_array($j)&&($j['e']??0)>time())?($j['d']??null):null;
}

/* ───────────── DNS over HTTPS ───────────── */
function doh(string $name,string $type,bool $dnssec=false,int $timeout=6):array{
  $timeout=max(1,min(8,$timeout)); $connectTimeout=min(4,$timeout);
  foreach(['https://dns.google/resolve','https://cloudflare-dns.com/dns-query'] as $ep){
    $ch=curl_init($ep.'?name='.rawurlencode($name).'&type='.rawurlencode($type).($dnssec?'&do=1':''));
    curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>$timeout,CURLOPT_CONNECTTIMEOUT=>$connectTimeout,
      CURLOPT_HTTPHEADER=>['Accept: application/dns-json'],CURLOPT_USERAGENT=>UA]);
    $b=curl_exec($ch); $code=curl_getinfo($ch,CURLINFO_RESPONSE_CODE); curl_close($ch);
    if($b&&$code===200){ $j=json_decode($b,true); if(is_array($j)&&isset($j['Status'])) return $j; }
  }
  return ['Status'=>2,'Answer'=>[],'fail'=>true];
}
function txt_records(string $name,int $timeout=6):array{
  $o=[];
  if(function_exists('dns_get_record')&&defined('DNS_TXT')){
    $records=@dns_get_record($name,DNS_TXT)?:[];
    foreach($records as $r){
      $txt=(string)($r['txt']??'');
      if($txt===''&&isset($r['entries'])&&is_array($r['entries'])) $txt=implode('',array_map('strval',$r['entries']));
      if($txt!=='') $o[]=trim($txt,'"');
    }
    if($o) return $o;
  }
  foreach((doh($name,'TXT',false,$timeout)['Answer']??[]) as $a)
    if(($a['type']??0)==16) $o[]=trim(str_replace('" "','',$a['data']),'"');
  return $o;
}
function caa_dec(string $d):string{
  if(strpos($d,'\\#')===0){ $p=preg_split('/\s+/',$d); $b=@hex2bin(implode('',array_slice($p,2)));
    if($b!==false&&strlen($b)>2){ $tl=ord($b[1]); return ord($b[0]).' '.substr($b,2,$tl).' "'.substr($b,2+$tl).'"'; } }
  return $d;
}

/* ───────────── resolusi aman (anti-SSRF) ───────────── */
function ip_public(string $ip):bool{
  if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4|FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE)) return false;
  $l=ip2long($ip);
  if(($l>>22)===(ip2long('100.64.0.0')>>22)) return false;      // CGNAT
  if(($l>>16)===(ip2long('169.254.0.0')>>16)) return false;     // link-local / metadata
  return true;
}
function pub_ip(string $host):?string{
  static $c=[]; if(array_key_exists($host,$c)) return $c[$host];
  $ips=@gethostbynamel($host)?:[];
  if(!$ips){ foreach((doh($host,'A')['Answer']??[]) as $a) if(($a['type']??0)==1) $ips[]=$a['data']; }
  if(!$ips) return $c[$host]=null;
  foreach($ips as $ip) if(!ip_public($ip)) return $c[$host]=null;
  return $c[$host]=$ips[0];
}

/* ───────────── HTTP client (curl_multi, pinned IP, no redirect) ───────────── */
function is_challenge(string $b):bool{ return stripos($b,'slowAES')!==false || (stripos($b,'__test')!==false && stripos($b,'aes.js')!==false); }
function add_i1(string $p):string{ return $p.(strpos($p,'?')===false?'?':'&').'i=1'; }
function run_batch(string $host,string $ip,array $chunk):array{
  $mh=curl_multi_init(); $H=[];
  foreach($chunk as $i=>$q){
    $sc=$q['scheme']??'https'; $port=$sc==='https'?443:80; $max=(int)($q['max']??300000);
    $timeout=max(1,min(20,(int)($q['timeout']??9))); $connectTimeout=min(5,$timeout);
    $s=new stdClass; $s->hm=[]; $s->body=''; $s->tr=false;
    $ch=curl_init($sc.'://'.$host.$q['path']);
    $o=[CURLOPT_FOLLOWLOCATION=>false,CURLOPT_CONNECTTIMEOUT=>$connectTimeout,CURLOPT_TIMEOUT=>$timeout,
      CURLOPT_SSL_VERIFYPEER=>false,CURLOPT_SSL_VERIFYHOST=>0,CURLOPT_USERAGENT=>UA,
      CURLOPT_RESOLVE=>["$host:$port:$ip"],CURLOPT_ENCODING=>'',
      CURLOPT_PROTOCOLS=>CURLPROTO_HTTP|CURLPROTO_HTTPS,
      CURLOPT_HTTPHEADER=>array_merge(['Accept: */*','Accept-Language: en'],$q['headers']??[]),
      CURLOPT_HEADERFUNCTION=>function($c,$l) use($s){
        $n=strlen($l); if(stripos($l,'HTTP/')===0){ $s->hm=[]; return $n; }
        $p=strpos($l,':'); if($p>0) $s->hm[strtolower(trim(substr($l,0,$p)))][]=trim(substr($l,$p+1));
        return $n; },
      CURLOPT_WRITEFUNCTION=>function($c,$d) use($s,$max){
        $s->body.=$d; if(strlen($s->body)>$max){ $s->body=substr($s->body,0,$max); $s->tr=true; return 0; }
        return strlen($d); }];
    $m=strtoupper($q['method']??'GET');
    if($m==='POST'){ $o[CURLOPT_POST]=true; $o[CURLOPT_POSTFIELDS]=$q['body']??''; }
    elseif($m!=='GET'){ $o[CURLOPT_CUSTOMREQUEST]=$m; }
    curl_setopt_array($ch,$o); curl_multi_add_handle($mh,$ch); $H[$i]=[$ch,$s,$sc];
  }
  do{ $st=curl_multi_exec($mh,$act); if($act>0) curl_multi_select($mh,0.5); }while($act>0&&$st===CURLM_OK);
  $out=[];
  foreach($H as $i=>[$ch,$s,$sc]){
    $h=[]; foreach($s->hm as $k=>$v) $h[$k]=implode(', ',$v);
    $out[$i]=['code'=>(int)curl_getinfo($ch,CURLINFO_RESPONSE_CODE),'err'=>$s->tr?'':curl_error($ch),
      'errno'=>$s->tr?0:curl_errno($ch),'h'=>$h,'hm'=>$s->hm,'body'=>$s->body,
      'time'=>(int)round(curl_getinfo($ch,CURLINFO_TOTAL_TIME)*1000),'scheme'=>$sc,'ip'=>$ip,
      'httpv'=>[1=>'HTTP/1.0',2=>'HTTP/1.1',3=>'HTTP/2',30=>'HTTP/3'][curl_getinfo($ch,CURLINFO_HTTP_VERSION)]??'HTTP/?','bypass'=>false];
    curl_multi_remove_handle($mh,$ch); curl_close($ch);
  }
  curl_multi_close($mh); return $out;
}
function http_multi(string $host,array $reqs):array{
  $reqs=array_values($reqs); $n=count($reqs); $ip=pub_ip($host);
  $blank=['code'=>0,'err'=>'host tidak resolve / bukan IP publik','errno'=>-1,'h'=>[],'hm'=>[],'body'=>'','time'=>0,'scheme'=>'https','ip'=>'','httpv'=>'','bypass'=>false];
  if(!$ip) return array_fill(0,$n,$blank);
  $res=[];
  foreach(array_chunk($reqs,6,true) as $ch) foreach(run_batch($host,$ip,$ch) as $i=>$r) $res[$i]=$r;
  for($round=0;$round<2;$round++){
    $retry=[];
    foreach($res as $i=>$r){ $q=$reqs[$i];
      if($r['code']===0&&in_array($r['errno'],[7,35],true)&&!isset($q['scheme'])&&empty($q['_h'])){
        $reqs[$i]['scheme']='http'; $reqs[$i]['_h']=1; $retry[$i]=$reqs[$i];
      } elseif($r['code']>0&&empty($q['_b'])&&is_challenge($r['body'])){
        $reqs[$i]['path']=add_i1($q['path']); $reqs[$i]['scheme']=$r['scheme']; $reqs[$i]['_b']=1; $retry[$i]=$reqs[$i];
      } }
    if(!$retry) break;
    foreach(array_chunk($retry,6,true) as $ch) foreach(run_batch($host,$ip,$ch) as $i=>$r){ $r['bypass']=!empty($reqs[$i]['_b']); $res[$i]=$r; }
  }
  ksort($res); return array_values($res);
}
function http_req(string $d,string $path,array $o=[]):array{ return http_multi($d,[['path'=>$path]+$o])[0]; }
function home(string $d):array{ static $c=[]; return $c[$d]??=http_req($d,'/'); }
function looks_html(string $b):bool{ return (bool)preg_match('/^\s*<(!doctype|html|head|body|\?xml)/i',$b); }

/* ───────────── verifikasi kepemilikan ───────────── */
function verify_owner(string $d):array{
  $t=tok($d); $why=[];
  $paths=['/secscan-'.$t.'.txt','/.well-known/secscan-'.$t.'.txt'];
  $reqs=[]; foreach($paths as $p) $reqs[]=['path'=>$p,'max'=>512,'timeout'=>5];
  foreach(http_multi($d,$reqs) as $i=>$r){
    $b=trim($r['body']);
    if($r['code']===200&&($b===$t||$b==='secscan-verify='.$t)) return ['ok'=>true,'m'=>'file'];   // harus EXACT (anti reflected-404)
    $why[]=$paths[$i].' → '.($r['code']?:$r['err']);
  }
  foreach(['_secscan.'.$d,$d] as $n)
    foreach(txt_records($n,3) as $x) if(trim($x)==='secscan-verify='.$t) return ['ok'=>true,'m'=>'dns'];
  return ['ok'=>false,'why'=>'token tidak ditemukan ('.implode('; ',$why).')'];
}

/* ═════════════ MODUL: Header, cookie, WAF  (#01–#08, #13, #14, #19, #80) ═════════════ */
function m_headers(string $d):array{
  $r=home($d);
  if($r['code']===0) return [R('HDR-00','Konektivitas web',G1,'FAIL','Tidak dapat terhubung: '.$r['err'],3)];
  $h=$r['h']; $hm=$r['hm']; $o=[]; $https=$r['scheme']==='https';
  $o[]=R('HDR-00','Koneksi & fingerprint',G1,'INFO',sprintf('HTTP %d · %s · %s · IP %s · %d ms · Server: %s',$r['code'],strtoupper($r['scheme']),$r['httpv'],$r['ip'],$r['time'],$h['server']??'(disembunyikan)').($r['bypass']?' · challenge anti-bot hosting dilewati via ?i=1':''),0);
  if(is_challenge($r['body'])) $o[]=R('HDR-00b','Anti-bot challenge hosting',G1,'WARN','Halaman challenge (aes.js) tidak dapat dilewati — hasil header/konten bisa tidak akurat.',1);

  // #01 WAF / edge
  $s=[]; $sv=strtolower($h['server']??'');
  if(isset($h['cf-ray'])||strpos($sv,'cloudflare')!==false) $s[]='Cloudflare';
  if(isset($h['x-sucuri-id'])||isset($h['x-sucuri-cache'])) $s[]='Sucuri';
  if(isset($h['x-amz-cf-id'])||stripos($h['via']??'','cloudfront')!==false) $s[]='CloudFront';
  if(isset($h['x-iinfo'])||preg_match('/incap_ses|visid_incap/',$h['set-cookie']??'')) $s[]='Imperva';
  if(preg_grep('/^x-akamai/',array_keys($h))||strpos($sv,'akamai')!==false) $s[]='Akamai';
  if(isset($h['x-azure-ref'])) $s[]='Azure Front Door';
  if(strpos($sv,'ddos-guard')!==false) $s[]='DDoS-Guard';
  if(strpos($sv,'bunny')!==false) $s[]='BunnyCDN';
  $o[]=$s?R('HDR-01','WAF & Edge Proxy',G1,'PASS','Terdeteksi: '.implode(', ',$s),1.5,'T1590.005')
          :R('HDR-01','WAF & Edge Proxy',G1,'WARN','Direct host ('.$r['ip'].') tanpa WAF/CDN edge terdeteksi.',1.5,'T1590.005','Letakkan di belakang Cloudflare/WAF (plan gratis tersedia).');

  // #02 HSTS
  $hs=$h['strict-transport-security']??null;
  if(!$https) $o[]=R('HDR-02','Strict-Transport-Security',G1,'FAIL','Situs tidak melayani HTTPS.',3,'T1557','Aktifkan SSL lalu paksa HTTPS.');
  elseif(!$hs) $o[]=R('HDR-02','Strict-Transport-Security',G1,'FAIL','Header HSTS tidak ada (rentan SSL stripping).',3,'T1557','Strict-Transport-Security: max-age=31536000; includeSubDomains');
  else{ preg_match('/max-age=(\d+)/i',$hs,$m); $a=(int)($m[1]??0);
    $o[]=$a>=15552000?R('HDR-02','Strict-Transport-Security',G1,'PASS','max-age='.$a.(stripos($hs,'includesubdomains')!==false?' · includeSubDomains':''),3,'T1557')
                     :R('HDR-02','Strict-Transport-Security',G1,'WARN','max-age terlalu pendek ('.$a.').',3,'T1557','Naikkan max-age ≥ 31536000.'); }

  // #03 clickjacking
  $xfo=strtoupper($h['x-frame-options']??''); $csp=$h['content-security-policy']??''; $ro=$h['content-security-policy-report-only']??'';
  $o[]=(in_array($xfo,['DENY','SAMEORIGIN'],true)||stripos($csp,'frame-ancestors')!==false)
    ?R('HDR-03','Anti-Clickjacking',G1,'PASS',$xfo?:'CSP frame-ancestors',2,'T1189')
    :R('HDR-03','Anti-Clickjacking',G1,'FAIL','X-Frame-Options / frame-ancestors tidak ada.',2,'T1189','X-Frame-Options: SAMEORIGIN');

  // #04 CSP
  if(!$csp) $o[]=R('HDR-04','Content-Security-Policy',G1,$ro?'WARN':'FAIL',$ro?'Hanya Report-Only (belum memblokir).':'CSP tidak ditemukan (tanpa lapisan mitigasi XSS).',3,'T1059.007',"Content-Security-Policy: default-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'");
  else{ $w=[];
    if(preg_match('/(script-src|default-src)[^;]*\'unsafe-inline\'/i',$csp)) $w[]="'unsafe-inline'";
    if(preg_match('/(script-src|default-src)[^;]*\'unsafe-eval\'/i',$csp)) $w[]="'unsafe-eval'";
    if(preg_match('/(script-src|default-src)[^;]*(\s|^)\*(\s|;|$)/i',$csp)) $w[]='wildcard *';
    $o[]=$w?R('HDR-04','Content-Security-Policy',G1,'WARN','CSP ada tapi lemah: '.implode(', ',$w),3,'T1059.007','Gunakan nonce/hash, hapus unsafe-*.')
            :R('HDR-04','Content-Security-Policy',G1,'PASS','CSP aktif tanpa direktif berbahaya.',3,'T1059.007'); }

  // #05 nosniff, #06 referrer/permissions, #07 isolasi origin
  $o[]=strtolower($h['x-content-type-options']??'')==='nosniff'?R('HDR-05','MIME-Sniffing Prevention',G1,'PASS','nosniff aktif.',1.5,'T1204')
      :R('HDR-05','MIME-Sniffing Prevention',G1,'FAIL','X-Content-Type-Options: nosniff hilang.',1.5,'T1204','X-Content-Type-Options: nosniff');
  $rp=isset($h['referrer-policy']); $pp=isset($h['permissions-policy'])||isset($h['feature-policy']);
  $o[]=($rp&&$pp)?R('HDR-06','Referrer & Permissions Policy',G1,'PASS','Keduanya ada.',1.5,'T1592')
      :R('HDR-06','Referrer & Permissions Policy',G1,$rp||$pp?'WARN':'FAIL','Hilang: '.implode(' & ',array_filter([$rp?'':'Referrer-Policy',$pp?'':'Permissions-Policy'])),1.5,'T1592','Referrer-Policy: strict-origin-when-cross-origin | Permissions-Policy: camera=(), microphone=(), geolocation=()');
  $co=array_filter([isset($h['cross-origin-opener-policy'])?'COOP':null,isset($h['cross-origin-resource-policy'])?'CORP':null,isset($h['cross-origin-embedder-policy'])?'COEP':null]);
  $o[]=R('HDR-07','Cross-Origin Isolation (COOP/CORP/COEP)',G1,count($co)===3?'PASS':(count($co)?'WARN':'FAIL'),$co?'Ada: '.implode(', ',$co):'COOP/CORP/COEP belum diterapkan.',1,'T1190','Cross-Origin-Opener-Policy: same-origin | Cross-Origin-Resource-Policy: same-origin');

  // #19 banner leak
  $lk=[]; if(preg_match('/\d+\.\d+/',$h['server']??'')) $lk[]='Server: '.$h['server'];
  foreach(['x-powered-by','x-aspnet-version','x-aspnetmvc-version','x-generator'] as $k) if(isset($h[$k])) $lk[]=$k.': '.$h[$k];
  $o[]=$lk?R('HDR-08','Server Header Leak',G1,'WARN','Bocor: '.implode(' | ',$lk),1,'T1592.002','Sembunyikan versi (ServerTokens Prod, expose_php=Off).')
          :R('HDR-08','Server Header Leak',G1,'PASS','Banner bersih ('.($h['server']??'tanpa Server header').').',1,'T1592.002');

  // #14 cookie flags, #80 prefix, #13 cache
  $bad=[]; $sens=[]; $cnt=0;
  foreach(($hm['set-cookie']??[]) as $c){ $n=trim(explode('=',$c,2)[0]); if($n==='__test') continue; $cnt++;
    $m=[]; if($https&&!preg_match('/;\s*secure(;|$)/i',$c)) $m[]='Secure';
    if(!preg_match('/;\s*httponly/i',$c)) $m[]='HttpOnly';
    if(!preg_match('/;\s*samesite=/i',$c)) $m[]='SameSite';
    if($m) $bad[]=$n.' ('.implode(',',$m).')';
    if(preg_match('/sess|token|auth|sid|jwt|login/i',$n)&&!preg_match('/^__(Host|Secure)-/',$n)) $sens[]=$n; }
  $o[]=!$cnt?R('APP-01','Cookie Flags (Secure/HttpOnly/SameSite)',G2,'PASS','Tidak ada cookie pada respons awal.',2,'T1539')
    :($bad?R('APP-01','Cookie Flags (Secure/HttpOnly/SameSite)',G2,'FAIL','Flag kurang: '.implode('; ',$bad),2,'T1539','Set-Cookie: ...; Secure; HttpOnly; SameSite=Lax')
          :R('APP-01','Cookie Flags (Secure/HttpOnly/SameSite)',G2,'PASS',$cnt.' cookie memiliki flag lengkap.',2,'T1539'));
  $o[]=$sens?R('APP-02','Cookie Prefix Hardening',G2,'WARN','Cookie sensitif tanpa prefix: '.implode(', ',$sens),1,'RFC 6265bis','Gunakan __Host- / __Secure-.')
           :R('APP-02','Cookie Prefix Hardening',G2,'PASS','Tidak ada cookie sesi sensitif tanpa prefix.',1,'RFC 6265bis');
  $cc=strtolower($h['cache-control']??'');
  $o[]=($cnt&&!preg_match('/no-store|no-cache|private/',$cc))?R('APP-03','Cache-Control pada respons bercookie',G2,'WARN','Respons set-cookie tanpa no-store/private.',1,'T1539','Cache-Control: no-store')
      :R('APP-03','Cache-Control',G2,'PASS',$cc?:'(tidak ada cookie sesi)',1,'T1539');
  return $o;
}

/* ═════════════ MODUL: Metode HTTP & redirect (#07, INJ-09) ═════════════ */
function m_methods(string $d):array{
  $r=http_multi($d,[['path'=>'/','scheme'=>'http','max'=>3000],['path'=>'/','method'=>'TRACE','max'=>3000],['path'=>'/','method'=>'OPTIONS','max'=>1000]]);
  $o=[]; $a=$r[0];
  if($a['code']===0) $o[]=R('MTH-01','Redirect HTTP→HTTPS',G1,'PASS','Port 80 tidak melayani HTTP.',2,'T1557');
  elseif(in_array($a['code'],[301,302,303,307,308],true)&&preg_match('#^https://#i',$a['h']['location']??'')) $o[]=R('MTH-01','Redirect HTTP→HTTPS',G1,'PASS','HTTP '.$a['code'].' → '.$a['h']['location'],2,'T1557');
  else $o[]=R('MTH-01','Redirect HTTP→HTTPS',G1,'FAIL','HTTP (80) melayani konten tanpa redirect ke HTTPS (code '.$a['code'].').',2,'T1557','Paksa HTTPS di server/.htaccess (RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]).');
  $t=$r[1];
  $o[]=($t['code']===200&&stripos($t['body'],'TRACE / HTTP')!==false)?R('MTH-02','HTTP TRACE',G1,'FAIL','TRACE aktif (cross-site tracing).',2,'T1071.001 / CWE-650','Nonaktifkan TRACE (TraceEnable off).')
        :R('MTH-02','HTTP TRACE',G1,'PASS','TRACE tidak echo (HTTP '.($t['code']?:'-').').',2,'T1071.001 / CWE-650');
  $al=$r[2]['h']['allow']??'';
  $o[]=preg_match('/PUT|DELETE|CONNECT|PATCH|TRACE/i',$al)?R('MTH-03','OPTIONS / Allowed Methods',G1,'WARN','Allow: '.$al,1,'CWE-650','Batasi ke GET, POST, HEAD.')
        :R('MTH-03','OPTIONS / Allowed Methods',G1,'PASS',$al?'Allow: '.$al:'Tidak ada daftar method berisiko.',1,'CWE-650');
  return $o;
}

/* ═════════════ MODUL: TLS (#46, #72, #77) ═════════════ */
function name_match(string $host,string $san,string $cn):bool{
  $n=[]; foreach(explode(',',$san) as $p){ $p=trim($p); if(stripos($p,'DNS:')===0) $n[]=strtolower(substr($p,4)); }
  if(!$n&&$cn) $n[]=strtolower($cn);
  foreach($n as $x){ if($x===$host) return true;
    if(strpos($x,'*.')===0){ $suf=substr($x,1); if(substr($host,-strlen($suf))===$suf&&substr_count($host,'.')===substr_count($x,'.')) return true; } }
  return false;
}
function m_tls(string $d):array{
  $ip=pub_ip($d); if(!$ip) return [R('TLS-00','Resolusi host',G5,'FAIL','Domain tidak resolve ke IP publik.',2)];
  $ctx=stream_context_create(['ssl'=>['capture_peer_cert'=>true,'verify_peer'=>false,'verify_peer_name'=>false,'SNI_enabled'=>true,'peer_name'=>$d,'allow_self_signed'=>true]]);
  $fp=@stream_socket_client("ssl://$ip:443",$en,$es,7,STREAM_CLIENT_CONNECT,$ctx);
  if(!$fp) return [R('TLS-00','Handshake TLS :443',G5,'FAIL','Handshake gagal: '.($es?:'timeout/port tertutup'),3,'T1557')];
  $cry=stream_get_meta_data($fp)['crypto']??[]; $cert=stream_context_get_params($fp)['options']['ssl']['peer_certificate']??null; fclose($fp);
  $o=[]; $pr=$cry['protocol']??'?';
  $o[]=in_array($pr,['TLSv1.3','TLSv1.2'],true)?R('TLS-01','Protokol & Cipher',G5,'PASS',$pr.' · '.($cry['cipher_name']??'').' · '.($cry['cipher_bits']??'').' bit',3,'T1557 / CWE-295')
      :R('TLS-01','Protokol & Cipher',G5,'FAIL','Protokol usang/tidak diketahui: '.$pr,3,'T1557 / CWE-295','Gunakan TLS 1.2+ saja.');
  if(!$cert) return $o;
  $c=openssl_x509_parse($cert); $days=(int)floor(($c['validTo_time_t']-time())/86400);
  $iss=$c['issuer']['O']??($c['issuer']['CN']??'?');
  $o[]=$days<0?R('TLS-02','Masa berlaku sertifikat',G5,'FAIL','KEDALUWARSA '.abs($days).' hari lalu ('.$iss.').',3,'CWE-295','Perbarui sertifikat.')
      :($days<14?R('TLS-02','Masa berlaku sertifikat',G5,'FAIL','Sisa '.$days.' hari ('.$iss.').',3,'CWE-295','Perbarui segera.')
      :($days<30?R('TLS-02','Masa berlaku sertifikat',G5,'WARN','Sisa '.$days.' hari ('.$iss.').',3,'CWE-295','Jadwalkan perpanjangan.')
      :R('TLS-02','Masa berlaku sertifikat',G5,'PASS','Sisa '.$days.' hari · penerbit '.$iss,3,'CWE-295')));
  $san=$c['extensions']['subjectAltName']??'';
  $o[]=name_match($d,$san,$c['subject']['CN']??'')?R('TLS-03','Kecocokan nama sertifikat',G5,'PASS','Sesuai dengan '.$d,2,'CWE-295')
      :R('TLS-03','Kecocokan nama sertifikat',G5,'FAIL','Sertifikat tidak mencakup '.$d.' (SAN: '.mb_substr($san,0,120).')',2,'CWE-295','Terbitkan sertifikat yang mencakup hostname ini.');
  $kd=openssl_pkey_get_details(openssl_pkey_get_public($cert)); $bits=$kd['bits']??0; $kt=($kd['type']??-1)===OPENSSL_KEYTYPE_RSA?'RSA':'EC/lainnya';
  $sig=$c['signatureTypeSN']??'';
  $weak=($kt==='RSA'&&$bits<2048)||preg_match('/md5|sha1(?!\d)/i',$sig);
  $o[]=$weak?R('TLS-04','Kekuatan kunci & signature',G5,'FAIL',"$kt $bits bit · $sig",2,'CWE-326','Gunakan RSA ≥2048 / ECDSA dan SHA-256+.')
            :R('TLS-04','Kekuatan kunci & signature',G5,'PASS',"$kt $bits bit · $sig",2,'CWE-326');
  // trust chain
  $ch=curl_init("https://$d/"); curl_setopt_array($ch,[CURLOPT_NOBODY=>true,CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>8,CURLOPT_RESOLVE=>["$d:443:$ip"],CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,CURLOPT_USERAGENT=>UA]);
  curl_exec($ch); $e=curl_errno($ch); $em=curl_error($ch); curl_close($ch);
  $o[]=$e===0?R('TLS-05','Rantai kepercayaan (chain)',G5,'PASS','Sertifikat tepercaya oleh CA bundle host scanner.',2,'T1557')
      :R('TLS-05','Rantai kepercayaan (chain)',G5,in_array($e,[60,51,58,77,83],true)?'FAIL':'INFO','Verifikasi gagal: '.$em,2,'T1557','Pastikan intermediate certificate ikut dipasang.');
  // OCSP stapling
  if(defined('CURLOPT_SSL_VERIFYSTATUS')){
    $ch=curl_init("https://$d/"); curl_setopt_array($ch,[CURLOPT_NOBODY=>true,CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>8,CURLOPT_RESOLVE=>["$d:443:$ip"],CURLOPT_SSL_VERIFYPEER=>false,CURLOPT_SSL_VERIFYHOST=>0,CURLOPT_SSL_VERIFYSTATUS=>true,CURLOPT_USERAGENT=>UA]);
    curl_exec($ch); $e=curl_errno($ch); curl_close($ch);
    $o[]=$e===0?R('TLS-06','OCSP Stapling',G5,'PASS','Stapled response valid.',0.5,'RFC 6066')
        :($e===91?R('TLS-06','OCSP Stapling',G5,'WARN','Tidak ada OCSP staple (fallback CRL/OCSP klien).',0.5,'RFC 6066','Aktifkan ssl_stapling.')
        :R('TLS-06','OCSP Stapling',G5,'INFO','Tidak dapat diverifikasi dari host ini (curl err '.$e.').',0));
  }
  return $o;
}

/* ═════════════ MODUL: Port (#21–#30) ═════════════ */
function ports_def():array{ return [
  80=>['HTTP Web','info'],443=>['HTTPS SSL','need'],21=>['FTP (legacy)','bad'],22=>['SSH Remote Shell','warn'],23=>['Telnet','bad'],
  8080=>['HTTP-Proxy/Alt','warn'],8443=>['HTTPS-Alt/Admin console','warn'],8000=>['FastAPI/Django dev','bad'],8888=>['Admin/Jupyter','bad'],
  3000=>['Node/React dev','bad'],5000=>['Flask/Python API','bad'],3306=>['MySQL','bad'],5432=>['PostgreSQL','bad'],
  6379=>['Redis','bad'],27017=>['MongoDB','bad'],9200=>['Elasticsearch','bad'],3389=>['RDP','bad'],445=>['SMB','bad']]; }
function m_port(string $d,int $p):array{
  $def=ports_def(); if(!isset($def[$p])) return [];
  $ip=pub_ip($d); if(!$ip) return [R("PRT-$p",'Port',G3A,'FAIL','Host tidak resolve ke IP publik',1)];
  $f=@fsockopen($ip,$p,$en,$es,2.0); $open=(bool)$f; if($f) fclose($f);
  [$svc,$k]=$def[$p]; $id="PRT-$p"; $t="Port $p/tcp · $svc";
  if($k==='info') return [R($id,$t,G3A,'INFO',$open?'OPEN (publik)':'CLOSED',0,'T1046')];
  if($k==='need') return [R($id,$t,G3A,$open?'PASS':'FAIL',$open?'OPEN (diharapkan untuk HTTPS)':'HTTPS tidak tersedia',2,'T1046')];
  if(!$open) return [R($id,$t,G3A,'INFO','Tidak dapat dijangkau dari host scanner. Port mungkin tertutup, difilter, atau diblokir oleh egress hosting; hasil ini bukan bukti bahwa port pasti tertutup.',0,'T1046')];
  return [R($id,$t,G3A,$k==='bad'?'FAIL':'WARN','TERBUKA ke publik — '.$svc,2.5,'T1046 / T1133','Tutup di firewall atau batasi ke IP tepercaya.')];
}

/* ═════════════ MODUL: Subdomain & takeover (#31–#44, #78) ═════════════ */
function subs_def():array{ return ['api','dev','staging','admin','app','portal','mail','vpn','auth','corp','internal','git','jenkins','test','www','ftp','cpanel','webmail','beta','old','backup']; }
function m_subs(string $d,int $b):array{
  $L=array_slice(subs_def(),$b*8,8); $o=[];
  $rd='secscan-'.bin2hex(random_bytes(4)).'.'.$d; $wild=(bool)array_filter(doh($rd,'A')['Answer']??[],fn($a)=>($a['type']??0)==1);
  $prov='/(github\.io|herokuapp\.com|herokudns\.com|s3[.-][a-z0-9.-]*amazonaws\.com|azurewebsites\.net|cloudapp\.azure\.com|trafficmanager\.net|blob\.core\.windows\.net|netlify\.app|vercel\.app|surge\.sh|readme\.io|ghost\.io|zendesk\.com|myshopify\.com|statuspage\.io|bitbucket\.io|pantheonsite\.io|unbouncepages\.com|helpscoutdocs\.com|webflow\.io|fly\.dev|firebaseapp\.com|web\.app)\.?$/i';
  $sensn=['admin','dev','staging','internal','git','jenkins','test','vpn','backup','old','cpanel','beta'];
  foreach($L as $i=>$s){ $n="$s.$d"; $id='SUB-'.sprintf('%02d',$b*8+$i+1);
    $j=doh($n,'A'); $ips=[]; $cn=[];
    foreach(($j['Answer']??[]) as $a){ if(($a['type']??0)==1) $ips[]=$a['data']; if(($a['type']??0)==5) $cn[]=rtrim($a['data'],'.'); }
    if(!empty($j['fail'])){ $o[]=R($id,$n,G3B,'INFO','DNS resolver error',0,'T1584.001'); continue; }
    if(!$ips&&!$cn) $o[]=R($id,$n,G3B,'PASS','ISOLATED · tidak terdaftar',0.3,'T1584.001');
    elseif($cn&&!$ips){ $hit=preg_match($prov,end($cn));
      $o[]=R($id,$n,G3B,$hit?'FAIL':'WARN','CNAME → '.end($cn).' tidak resolve (dangling)'.($hit?' ke provider rawan takeover':''),$hit?4:1.5,'T1584.001','Hapus record CNAME atau klaim kembali resource tujuan.'); }
    else{ $same=$wild; $o[]=R($id,$n,G3B,$same?'INFO':(in_array($s,$sensn,true)?'WARN':'INFO'),'AKTIF → '.implode(',',array_slice($ips,0,3)).($cn?' (CNAME '.end($cn).')':'').($same?' · kemungkinan wildcard DNS':''),in_array($s,$sensn,true)&&!$same?1:0,'T1590','Pastikan subdomain ini terdaftar, dipatch, dan tidak menampilkan panel internal.'); } }
  return $o;
}

/* ═════════════ MODUL: File sensitif (#16, INJ-10) ═════════════ */
function files_list():array{ return [
 ['/.env','.env','/^\s*[A-Z][A-Z0-9_]{2,}\s*=/m'],['/.env.local','.env.local','/^\s*[A-Z][A-Z0-9_]{2,}\s*=/m'],['/.env.production','.env.production','/^\s*[A-Z][A-Z0-9_]{2,}\s*=/m'],
 ['/.git/HEAD','Git HEAD','/^ref:\s*refs\//'],['/.git/config','Git config','/\[core\]/'],['/.svn/wc.db','SVN DB','/^SQLite format 3/'],
 ['/.htpasswd','htpasswd','/^[^\s:]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[A-Za-z0-9\/.]{13}$)/m'],['/.DS_Store','.DS_Store','/\A\x00\x00\x00\x01Bud1/'],
 ['/.aws/credentials','AWS credentials','/aws_access_key_id/i'],['/.ssh/id_rsa','SSH private key','/BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY/'],['/id_rsa','SSH private key','/BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY/'],
 ['/.npmrc','.npmrc','/_authToken|registry\s*=/'],['/.docker/config.json','Docker auth','/"auths"/'],
 ['/terraform.tfstate','Terraform state','/"terraform_version"|"serial"\s*:/'],['/.terraform/terraform.tfstate','Terraform state','/"terraform_version"|"serial"\s*:/'],['/terraform.tfvars','tfvars','/^\s*[a-z_]+\s*=\s*"/m'],
 ['/backup.sql','SQL dump','/CREATE TABLE|INSERT INTO|DROP TABLE|mysqldump/i'],['/dump.sql','SQL dump','/CREATE TABLE|INSERT INTO|DROP TABLE|mysqldump/i'],
 ['/database.sql','SQL dump','/CREATE TABLE|INSERT INTO|DROP TABLE|mysqldump/i'],['/db.sql','SQL dump','/CREATE TABLE|INSERT INTO|DROP TABLE|mysqldump/i'],
 ['/backup.zip','Backup ZIP','/\APK\x03\x04/'],['/site.zip','Backup ZIP','/\APK\x03\x04/'],['/www.zip','Backup ZIP','/\APK\x03\x04/'],['/backup.tar.gz','Backup tar.gz','/\A\x1f\x8b/'],
 ['/wp-config.php.bak','wp-config backup','/DB_PASSWORD|DB_NAME/'],['/wp-config.php~','wp-config backup','/DB_PASSWORD|DB_NAME/'],['/config.php.bak','config backup','/password|\$db|DB_/i'],
 ['/phpinfo.php','phpinfo','/phpinfo\(\)|PHP Version/'],['/info.php','phpinfo','/phpinfo\(\)|PHP Version/'],
 ['/docker-compose.yml','docker-compose','/^\s*services:/m'],['/Dockerfile','Dockerfile','/^\s*FROM\s+\S+/m'],['/.gitlab-ci.yml','GitLab CI','/^\s*(stages|script|image):/m'],
 ['/storage/logs/laravel.log','Laravel log','/\[\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}\]/'],['/error_log','error_log','/PHP (Warning|Fatal|Notice)|\[error\]/'],
 ['/sftp-config.json','sftp-config','/"host"|"password"/'],['/.vscode/sftp.json','vscode sftp','/"host"|"password"/'],['/server-status','Apache status','/Apache Server Status/'],
];}
function m_files(string $d,int $b):array{
  $L=array_slice(files_list(),$b*9,9); $q=[]; foreach($L as $f) $q[]=['path'=>$f[0],'max'=>8192];
  $res=http_multi($d,$q); $o=[];
  foreach($L as $i=>$f){ $r=$res[$i]; $hit=$r['code']===200&&preg_match($f[2],$r['body']);
    $o[]=R('FIL-'.sprintf('%02d',$b*9+$i+1),$f[1].' · '.$f[0],G4,$hit?'FAIL':'PASS',$hit?'TERPAPAR (HTTP 200 + signature konten cocok). Hapus/blokir & rotasi secret.':'Tidak terpapar (HTTP '.($r['code']?:'err').')',$hit?5:0.15,'T1083 / T1552.001','Hapus dari webroot atau blokir akses via server config.'); }
  return $o;
}

/* ═════════════ MODUL: Probe A — dir listing & source map (INJ-11, INJ-19) ═════════════ */
function same_origin_scripts(string $d,string $html):array{
  $o=[]; if(preg_match_all('/<script\b[^>]*\bsrc=["\']([^"\']+)["\']/i',$html,$m)) foreach($m[1] as $s){
    $s=html_entity_decode($s); $p=parse_url(strpos($s,'//')===0?'https:'.$s:$s);
    if(isset($p['host'])&&strtolower($p['host'])!==$d) continue; $path=$p['path']??'';
    if(substr($path,-3)!=='.js') continue; if($path[0]!=='/') $path='/'.$path; $o[$path]=1; }
  return array_slice(array_keys($o),0,4);
}
function m_probe_a(string $d):array{
  $dirs=['/uploads/','/images/','/img/','/assets/','/static/','/files/','/backup/','/logs/','/includes/','/vendor/'];
  $js=same_origin_scripts($d,home($d)['body']); $q=[];
  foreach($dirs as $p) $q[]=['path'=>$p,'max'=>6000]; foreach($js as $p) $q[]=['path'=>$p.'.map','max'=>600];
  $res=http_multi($d,$q); $o=[]; $ex=[];
  foreach($dirs as $i=>$p){ if($res[$i]['code']===200&&preg_match('/<title>Index of|Directory listing for|<h1>Index of/i',$res[$i]['body'])) $ex[]=$p; }
  $o[]=$ex?R('INJ-11','Directory Listing',G4,'FAIL','Auto-index aktif: '.implode(', ',$ex),3,'T1083 / CWE-548','Options -Indexes')
          :R('INJ-11','Directory Listing',G4,'PASS','Tidak ada directory listing pada '.count($dirs).' direktori umum.',1.5,'T1083 / CWE-548');
  $maps=[]; foreach($js as $k=>$p){ $r=$res[count($dirs)+$k]; if($r['code']===200&&preg_match('/"version"\s*:\s*3|"sources"\s*:/',$r['body'])) $maps[]=$p.'.map'; }
  $o[]=$maps?R('INJ-19','JavaScript Source Map',G4,'FAIL','Source map publik: '.implode(', ',$maps),2,'T1083 / CWE-540','Nonaktifkan sourcemap pada build produksi.')
            :R('INJ-19','JavaScript Source Map',G4,'PASS',$js?'Tidak ada .map publik untuk '.count($js).' file JS.':'Tidak ada JS lokal yang dianalisis.',1.5,'T1083 / CWE-540');
  return $o;
}

/* ═════════════ MODUL: Probe B — open redirect, SQL error, reflected XSS (INJ-16, 18, 21) ═════════════ */
function m_probe_b(string $d):array{
  $rp=['url','redirect','next','return','r','continue','dest','redirect_uri','goto']; $cn='https://secscan-canary.example.org/';
  $sq=['id','q','search','page','cat']; $xs=['q','s','search','name']; $can='secscan"><x7q9z'; $q=[];
  foreach($rp as $p) $q[]=['path'=>'/?'.$p.'='.rawurlencode($cn),'max'=>1500];
  foreach($sq as $p) $q[]=['path'=>'/?'.$p.'=1%27','max'=>30000];
  foreach($xs as $p) $q[]=['path'=>'/?'.$p.'='.rawurlencode($can),'max'=>60000];
  $res=http_multi($d,$q); $o=[]; $i=0;
  $or=[]; foreach($rp as $p){ $r=$res[$i++]; if($r['code']>=300&&$r['code']<400&&parse_url($r['h']['location']??'',PHP_URL_HOST)==='secscan-canary.example.org') $or[]=$p; }
  $o[]=$or?R('INJ-21','Open Redirect',G4,'FAIL','Redirect ke domain eksternal via parameter: '.implode(', ',$or),2.5,'T1566.002 / CWE-601','Whitelist tujuan redirect.')
          :R('INJ-21','Open Redirect',G4,'PASS','Parameter URL umum tidak menghasilkan redirect eksternal.',1.5,'T1566.002 / CWE-601');
  $pat='/You have an error in your SQL syntax|mysqli?_|SQLSTATE\[|ORA-\d{5}|PostgreSQL.{0,40}ERROR|Unclosed quotation mark|SQLite3?::|pg_query\(|Warning:.{0,60}(mysql|pg_)/i'; $sl=[];
  foreach($sq as $p){ $r=$res[$i++]; if(preg_match($pat,$r['body'])) $sl[]=$p; }
  $o[]=$sl?R('INJ-16','SQL Error Disclosure (single-quote probe)',G4,'FAIL','Pesan error DB bocor via parameter: '.implode(', ',$sl).' — indikasi kuat SQLi.',5,'T1190 / CWE-89','Gunakan prepared statement; matikan display_errors.')
          :R('INJ-16','SQL Error Disclosure (single-quote probe)',G4,'PASS','Tidak ada error DB pada probe tanda kutip tunggal.',2,'T1190 / CWE-89');
  $rx=[]; $enc=false; foreach($xs as $p){ $r=$res[$i++]; if(strpos($r['body'],$can)!==false) $rx[]=$p; elseif(strpos($r['body'],'x7q9z')!==false) $enc=true; }
  $o[]=$rx?R('INJ-18','Reflected XSS (canary tidak berbahaya)',G4,'FAIL','Input direfleksikan tanpa encoding via: '.implode(', ',$rx),4,'T1059.007 / CWE-79','Output-encode semua input; pasang CSP.')
          :R('INJ-18','Reflected XSS (canary tidak berbahaya)',G4,'PASS',$enc?'Input direfleksikan namun ter-encode.':'Canary tidak direfleksikan.',2,'T1059.007 / CWE-79');
  return $o;
}

/* ═════════════ MODUL: Probe C — CORS (INJ-15, INJ-22) ═════════════ */
function m_probe_c(string $d):array{
  $ev='https://evil.secscan.example'; $paths=['/','/api/'];
  $q=[]; foreach($paths as $p){ $q[]=['path'=>$p,'headers'=>['Origin: '.$ev],'max'=>500]; $q[]=['path'=>$p,'headers'=>['Origin: null'],'max'=>500]; }
  $r=http_multi($d,$q); $f1=[]; $f2=[]; $w1=[]; $w2=[];
  foreach($paths as $k=>$p){ $a=$r[$k*2]; $b=$r[$k*2+1];
    $ac=strtolower($a['h']['access-control-allow-credentials']??'')==='true'; $bc=strtolower($b['h']['access-control-allow-credentials']??'')==='true';
    if(($a['h']['access-control-allow-origin']??'')===$ev){ if($ac) $f1[]=$p; else $w1[]=$p; }
    if(($b['h']['access-control-allow-origin']??'')==='null'){ if($bc) $f2[]=$p; else $w2[]=$p; }
  }
  return [
   $f1?R('INJ-15','CORS Origin Reflection',G2,'FAIL','Origin asing direfleksikan DENGAN credentials: '.implode(',',$f1),4,'T1190','Whitelist origin eksplisit.')
      :($w1?R('INJ-15','CORS Origin Reflection',G2,'WARN','Origin asing direfleksikan: '.implode(',',$w1),2,'T1190','Whitelist origin.')
      :R('INJ-15','CORS Origin Reflection',G2,'PASS','Origin tidak tepercaya ditolak.',2,'T1190')),
   $f2?R('INJ-22','CORS Null Origin',G2,'FAIL','Origin: null diterima dengan credentials: '.implode(',',$f2),3,'T1190 / CWE-346','Jangan whitelist "null".')
      :($w2?R('INJ-22','CORS Null Origin',G2,'WARN','Origin: null diterima: '.implode(',',$w2),1.5,'T1190 / CWE-346')
      :R('INJ-22','CORS Null Origin',G2,'PASS','Origin: null ditolak.',1.5,'T1190 / CWE-346'))];
}

/* ═════════════ MODUL: Admin portal (#12, INJ-14) ═════════════ */
function m_admin(string $d):array{
  $L=[['/admin','Admin panel',null],['/administrator','Administrator',null],['/login','Login',null],['/wp-login.php','WordPress login','/user_login|wp-submit/'],
      ['/phpmyadmin/','phpMyAdmin','/phpMyAdmin|pma_/i'],['/adminer.php','Adminer','/Adminer/i'],['/manager/html','Tomcat Manager','/Tomcat/i'],['/cpanel','cPanel',null]];
  $q=[['path'=>'/secscan-nx-'.bin2hex(random_bytes(3)),'max'=>20000]]; foreach($L as $l) $q[]=['path'=>$l[0],'max'=>20000];
  $res=http_multi($d,$q); $base=$res[0]; $o=[]; $ex=[]; $db=[];
  foreach($L as $i=>$l){ $r=$res[$i+1]; if($r['code']!==200) continue;
    $soft=$base['code']===200&&abs(strlen($r['body'])-strlen($base['body']))<max(64,strlen($base['body'])*0.1);
    if($soft) continue;
    if($l[2]&&preg_match($l[2],$r['body'])){ if(in_array($l[0],['/phpmyadmin/','/adminer.php','/manager/html'],true)) $db[]=$l[0]; else $ex[]=$l[0]; }
    elseif(!$l[2]) $ex[]=$l[0]; }
  $o[]=$db?R('INJ-14a','Panel administrasi/DB terekspos',G4,'FAIL','Terpapar publik: '.implode(', ',$db),4,'T1069 / T1082','Batasi per IP / pindahkan path / pasang auth tambahan (htpasswd).')
          :R('INJ-14a','Panel administrasi/DB terekspos',G4,'PASS','phpMyAdmin/Adminer/Tomcat Manager tidak ditemukan.',2,'T1069 / T1082');
  $o[]=$ex?R('INJ-14b','Rute login/admin publik',G4,'INFO','Terdeteksi: '.implode(', ',$ex).' — pastikan rate-limit, MFA, dan lockout.',0,'T1078 / T1110')
          :R('INJ-14b','Rute login/admin publik',G4,'PASS',$base['code']===200?'Rute admin tidak tersedia / SPA client router (soft-404).':'Rute admin umum tidak ditemukan.',1,'T1069');
  return $o;
}

/* ═════════════ MODUL: Telemetry & debug (INJ-24) ═════════════ */
function m_telemetry(string $d):array{
  $L=[['/metrics','Prometheus metrics','/^# (HELP|TYPE) /m',1],['/actuator','Spring Actuator','/"_links"/',1],['/actuator/env','Actuator env','/propertySources/',1],
      ['/actuator/health','Actuator health','/"status"\s*:\s*"(UP|DOWN)"/',0],['/debug/vars','Go expvar','/"memstats"|"cmdline"/',1],['/_profiler/','Symfony Profiler','/Symfony Profiler/',1],
      ['/telescope','Laravel Telescope','/Laravel Telescope/i',1],['/_debugbar/open','PHP DebugBar','/phpdebugbar/i',1],['/server-info','Apache server-info','/Apache Server Information/',1]];
  $q=[]; foreach($L as $l) $q[]=['path'=>$l[0],'max'=>20000]; $res=http_multi($d,$q); $bad=[]; $warn=[];
  foreach($L as $i=>$l){
    $r=$res[$i];
    if($r['code']===200&&preg_match($l[2],$r['body'])){
      if($l[3]) $bad[]=$l[1].' ('.$l[0].')'; else $warn[]=$l[1].' ('.$l[0].')';
    }
  }
  return [$bad?R('INJ-24','Telemetry / Debug Endpoint',G4,'FAIL','Terpapar: '.implode(', ',$bad),4,'T1082 / CWE-200','Lindungi di balik auth/jaringan internal.')
          :($warn?R('INJ-24','Telemetry / Debug Endpoint',G4,'WARN','Health publik: '.implode(', ',$warn),1,'T1082 / CWE-200')
          :R('INJ-24','Telemetry / Debug Endpoint',G4,'PASS','Metrics/actuator/debug tidak terpapar.',2,'T1082 / CWE-200'))];
}

/* ═════════════ MODUL: API, GraphQL, AI endpoint (#09, INJ-12/13/18) ═════════════ */
function m_api(string $d):array{
  $docs=[['/swagger.json','/"swagger"|"openapi"/'],['/openapi.json','/"openapi"|"swagger"/'],['/v2/api-docs','/"swagger"/'],['/v3/api-docs','/"openapi"/'],['/api-docs','/"swagger"|"openapi"/'],['/swagger-ui/','/swagger-ui/i'],['/swagger/index.html','/swagger-ui/i']];
  $gq='{"query":"{__schema{queryType{name}}}"}'; $ai=[['/api/tags','/"models"\s*:\s*\[/'],['/v1/models','/"object"\s*:\s*"list"/']];
  $q=[]; foreach($docs as $x) $q[]=['path'=>$x[0],'max'=>20000];
  $q[]=['path'=>'/graphql','method'=>'POST','body'=>$gq,'headers'=>['Content-Type: application/json'],'max'=>20000];
  $q[]=['path'=>'/api/graphql','method'=>'POST','body'=>$gq,'headers'=>['Content-Type: application/json'],'max'=>20000];
  foreach($ai as $x) $q[]=['path'=>$x[0],'max'=>20000];
  $q[]=['path'=>'/api/chat','max'=>2000]; $q[]=['path'=>'/api/','max'=>2000];
  $r=http_multi($d,$q); $o=[]; $i=0; $ex=[];
  foreach($docs as $x){ $b=$r[$i++]; if($b['code']===200&&preg_match($x[1],$b['body'])) $ex[]=$x[0]; }
  $o[]=$ex?R('INJ-12','Spesifikasi API (OpenAPI/Swagger)',G4,'WARN','Dokumentasi API publik: '.implode(', ',$ex),2,'T1078 / T1190','Batasi akses docs di produksi.')
          :R('INJ-12','Spesifikasi API (OpenAPI/Swagger)',G4,'PASS','Tidak ada spesifikasi API publik.',1.5,'T1078 / T1190');
  $g=[]; $ge=[]; foreach(['/graphql','/api/graphql'] as $p){ $b=$r[$i++]; if(preg_match('/"__schema"|"queryType"/',$b['body'])) $g[]=$p; elseif($b['code']===200&&strpos($b['body'],'"errors"')!==false) $ge[]=$p; }
  $o[]=$g?R('INJ-13','GraphQL Introspection',G4,'FAIL','Introspection aktif: '.implode(',',$g),3,'T1078 / CWE-200','Nonaktifkan introspection di produksi.')
         :R('INJ-13','GraphQL Introspection',G4,'PASS',$ge?'Endpoint GraphQL ada, introspection ditolak.':'Tidak ada endpoint GraphQL / introspection diblokir.',1.5,'T1078 / CWE-200');
  $llm=[]; foreach($ai as $x){ $b=$r[$i++]; if($b['code']===200&&preg_match($x[1],$b['body'])) $llm[]=$x[0]; }
  $o[]=$llm?R('INJ-18a','LLM API terbuka tanpa auth (Ollama/OpenAI-compat)',G4,'FAIL','Endpoint model terbuka: '.implode(', ',$llm),5,'AML.T0043 / T1190','Letakkan di belakang auth/reverse proxy; jangan expose 11434 / /api/tags.')
           :R('INJ-18a','LLM API terbuka tanpa auth (Ollama/OpenAI-compat)',G4,'PASS','Tidak ada endpoint daftar model publik.',2,'AML.T0043');
  $c=$r[$i++]; $a=$r[$i++];
  $o[]=R('INJ-18b','Endpoint AI chat & /api/',G4,'INFO','/api/chat: HTTP '.($c['code']?:'-').' · /api/: HTTP '.($a['code']?:'-').'. Uji prompt-injection/auth dilakukan manual (tool tidak mengirim payload jailbreak).',0,'AML.T0054');
  return $o;
}

/* ═════════════ MODUL: Analisis HTML — SRI, mixed content, bucket (INJ-17, INJ-20) ═════════════ */
function m_probe_e(string $d):array{
  $r=home($d); $html=$r['body']; $o=[]; $ext=[];
  if(preg_match_all('/<(script|link)\b[^>]*>/i',$html,$m)) foreach($m[0] as $tag){
    if(stripos($tag,'<link')===0&&!preg_match('/rel=["\']?stylesheet/i',$tag)) continue;
    if(!preg_match('/(?:src|href)=["\'](?:https?:)?\/\/([^\/"\']+)/i',$tag,$u)) continue;
    if(strtolower($u[1])===$d) continue; if(!preg_match('/\bintegrity=/i',$tag)) $ext[strtolower($u[1])]=1; }
  $o[]=$ext?R('INJ-17','Subresource Integrity (CDN)',G4,'WARN','Resource eksternal tanpa SRI: '.implode(', ',array_slice(array_keys($ext),0,6)),2,'T1195 / CWE-353','Tambahkan integrity="sha384-..." crossorigin="anonymous".')
           :R('INJ-17','Subresource Integrity (CDN)',G4,'PASS','Tidak ada script/CSS eksternal tanpa SRI.',2,'T1195 / CWE-353');
  $mx=($r['scheme']==='https')&&preg_match_all('/(?:src|action)=["\']http:\/\/[^"\']+/i',$html,$mm);
  $o[]=$mx?R('APP-04','Mixed Content',G2,'WARN','Ditemukan '.count($mm[0]).' resource HTTP pada halaman HTTPS.',1,'T1557','Ganti ke https://.')
          :R('APP-04','Mixed Content',G2,'PASS','Tidak ada mixed content pada halaman utama.',1,'T1557');
  if($r['scheme']==='http'&&preg_match('/<input[^>]+type=["\']?password/i',$html)) $o[]=R('APP-05','Form password via HTTP',G2,'FAIL','Form password dilayani lewat HTTP polos.',4,'T1040','Aktifkan HTTPS.');
  $bk=[]; if(preg_match_all('#https?://([a-z0-9][a-z0-9.-]{2,62})\.s3[.-][a-z0-9.-]*amazonaws\.com#i',$html,$a)) foreach($a[1] as $b) $bk['s3|'.strtolower($b)]=1;
  if(preg_match_all('#storage\.googleapis\.com/([a-z0-9][a-z0-9._-]{2,62})#i',$html,$a)) foreach($a[1] as $b) $bk['gcs|'.strtolower($b)]=1;
  $pub=[]; foreach(array_slice(array_keys($bk),0,3) as $k){ [$t,$b]=explode('|',$k);
    $x=$t==='s3'?http_req($b.'.s3.amazonaws.com','/',['max'=>4000]):http_req('storage.googleapis.com','/'.$b.'/',['max'=>4000]);
    if($x['code']===200&&strpos($x['body'],'<ListBucketResult')!==false) $pub[]=$b; }
  $o[]=$pub?R('INJ-20','Cloud Storage Bucket',G4,'FAIL','Bucket dapat di-list publik: '.implode(', ',$pub),5,'T1530 / CWE-200','Aktifkan Block Public Access.')
           :R('INJ-20','Cloud Storage Bucket',G4,'PASS',$bk?count($bk).' referensi bucket ditemukan, tidak ada yang list-able.':'Tidak ada referensi bucket S3/GCS di halaman utama.',2,'T1530 / CWE-200');
  return $o;
}

/* ═════════════ MODUL: DNS email & kriptografi (#45, #69–#71, #75, #76) ═════════════ */
function m_dns(string $d):array{
  $o=[]; $sp=array_values(array_filter(txt_records($d),fn($t)=>stripos($t,'v=spf1')===0));
  if(!$sp) $o[]=R('DNS-01','SPF (RFC 7208)',G5,'FAIL','Tidak ada record SPF — domain mudah dipalsukan.',2,'T1566 / T1590.005','TXT @ "v=spf1 -all" (tidak kirim email) atau "v=spf1 include:<penyedia> -all"');
  elseif(count($sp)>1) $o[]=R('DNS-01','SPF (RFC 7208)',G5,'FAIL','Lebih dari satu record SPF (invalid).',2,'T1566','Gabungkan menjadi satu record.');
  elseif(preg_match('/\s-all\b/',$sp[0])) $o[]=R('DNS-01','SPF (RFC 7208)',G5,'PASS',mb_substr($sp[0],0,140),2,'T1566');
  elseif(preg_match('/\s~all\b/',$sp[0])) $o[]=R('DNS-01','SPF (RFC 7208)',G5,'WARN','Softfail (~all): '.mb_substr($sp[0],0,120),2,'T1566','Pertimbangkan -all.');
  else $o[]=R('DNS-01','SPF (RFC 7208)',G5,'FAIL','SPF permisif: '.mb_substr($sp[0],0,120),2,'T1566','Akhiri dengan -all.');
  $dm=array_values(array_filter(txt_records('_dmarc.'.$d),fn($t)=>stripos($t,'v=DMARC1')===0)); $via='';
  $lab=explode('.',$d); if(!$dm&&count($lab)>=3){ $par=implode('.',array_slice($lab,1)); $dm=array_values(array_filter(txt_records('_dmarc.'.$par),fn($t)=>stripos($t,'v=DMARC1')===0)); $via=$dm?' (diwarisi dari '.$par.')':''; }
  if(!$dm) $o[]=R('DNS-02','DMARC (RFC 7489)',G5,'FAIL','Tidak ada kebijakan DMARC.',2,'T1566','TXT _dmarc "v=DMARC1; p=quarantine; rua=mailto:dmarc@'.$d.'"');
  else{ preg_match('/\bp=(\w+)/i',$dm[0],$m); $p=strtolower($m[1]??'none');
    $o[]=in_array($p,['reject','quarantine'],true)?R('DNS-02','DMARC (RFC 7489)',G5,'PASS','p='.$p.$via,2,'T1566'):R('DNS-02','DMARC (RFC 7489)',G5,'WARN','p=none (monitor saja)'.$via,2,'T1566','Naikkan ke quarantine/reject.'); }
  $found=[]; foreach(['default','google','selector1','selector2','k1','k2','mail','dkim','s1','s2','smtp','zoho'] as $s){
    foreach((doh($s.'._domainkey.'.$d,'TXT')['Answer']??[]) as $a){ if(in_array($a['type']??0,[16,5],true)){ $found[]=$s; break; } } }
  $o[]=$found?R('DNS-03','DKIM selector (RFC 6376)',G5,'PASS','Selector ditemukan: '.implode(', ',$found),1,'T1566'):R('DNS-03','DKIM selector (RFC 6376)',G5,'INFO','Selector umum tidak terdeteksi (selector kustom tidak dapat ditebak).',0,'T1566');
  $caa=[]; $n=$d; while(substr_count($n,'.')>=1){ foreach((doh($n,'CAA')['Answer']??[]) as $a) if(($a['type']??0)==257) $caa[]=caa_dec($a['data']); if($caa) break; $n=substr($n,strpos($n,'.')+1); }
  $o[]=$caa?R('DNS-04','CAA (RFC 8659)',G5,'PASS',mb_substr(implode(' | ',$caa),0,160),1,'T1584'):R('DNS-04','CAA (RFC 8659)',G5,'WARN','Tidak ada record CAA.',1,'T1584','CAA 0 issue "letsencrypt.org"');
  $j=doh($d,'A',true);
  $o[]=!empty($j['AD'])?R('DNS-05','DNSSEC',G5,'PASS','Resolver memvalidasi rantai DNSSEC (flag AD).',1,'RFC 4033'):R('DNS-05','DNSSEC',G5,'WARN','Tidak ada validasi DNSSEC.',1,'RFC 4033','Aktifkan DNSSEC di registrar/DNS host (jika didukung).');
  return $o;
}

/* ═════════════ MODUL: Well-known & policy files (#73, #74, #79) ═════════════ */
function m_wk(string $d):array{
  $r=http_multi($d,[['path'=>'/.well-known/security.txt','max'=>20000],['path'=>'/security.txt','max'=>20000],['path'=>'/robots.txt','max'=>60000],['path'=>'/llms.txt','max'=>5000],['path'=>'/.well-known/llms.txt','max'=>5000]]);
  $ok=fn($x)=>$x['code']===200&&!looks_html($x['body'])&&trim($x['body'])!=='';
  $o=[]; $s=$ok($r[0])?$r[0]:($ok($r[1])?$r[1]:null);
  if(!$s) $o[]=R('GOV-01','security.txt (RFC 9116)',G5,'WARN','Tidak ditemukan di /.well-known/security.txt.',1,'T1589','Buat file dengan Contact: & Expires:');
  else{ $hasC=preg_match('/^Contact:\s*\S+/mi',$s['body']); $hasE=preg_match('/^Expires:\s*(.+)$/mi',$s['body'],$m); $exp=$hasE?strtotime(trim($m[1])):false;
    $o[]=!$hasC?R('GOV-01','security.txt (RFC 9116)',G5,'FAIL','Field Contact: tidak ada.',1,'T1589','Tambahkan Contact: mailto:...')
        :((!$hasE||!$exp||$exp<time())?R('GOV-01','security.txt (RFC 9116)',G5,'WARN',!$hasE?'Field Expires: wajib namun tidak ada.':'Expires sudah lewat / tidak valid.',1,'T1589','Perbarui Expires.')
        :R('GOV-01','security.txt (RFC 9116)',G5,'PASS','Contact & Expires valid (sampai '.date('Y-m-d',$exp).').',1,'T1589')); }
  $o[]=($ok($r[3])||$ok($r[4]))?R('GOV-02','llms.txt (AI agent policy)',G5,'PASS','llms.txt tersedia.',0.5,'AML.T0054'):R('GOV-02','llms.txt (AI agent policy)',G5,'INFO','llms.txt tidak ada (opsional).',0,'AML.T0054');
  $rb=$r[2];
  if(!$ok($rb)) $o[]=R('GOV-03','robots.txt & direktif bot AI',G5,'WARN','robots.txt tidak ada (HTTP '.($rb['code']?:'-').') — bot AI/scraper tidak dibatasi.',0.5,'AML.T0054','Tambahkan User-agent: GPTBot / ClaudeBot / CCBot ... Disallow: /');
  else{ $ai=(bool)preg_match('/user-agent:\s*(gptbot|claudebot|ccbot|google-extended|perplexitybot|bytespider|anthropic-ai|amazonbot|applebot-extended)/i',$rb['body']);
    $o[]=$ai?R('GOV-03','robots.txt & direktif bot AI',G5,'PASS','Direktif bot AI terkonfigurasi.',0.5,'AML.T0054'):R('GOV-03','robots.txt & direktif bot AI',G5,'WARN','Belum ada direktif bot AI spesifik.',0.5,'AML.T0054','Tambahkan blok User-agent untuk crawler AI.');
    preg_match_all('/^Disallow:\s*(\S*(admin|backup|secret|private|internal|config|\.git|dump|\bdb\b)\S*)/mi',$rb['body'],$m);
    $o[]=!empty($m[1])?R('GOV-04','robots.txt membocorkan path sensitif',G5,'WARN','Path: '.implode(', ',array_slice(array_unique($m[1]),0,6)),0.5,'T1083','Jangan daftarkan path rahasia di robots.txt; lindungi dengan auth.')
                      :R('GOV-04','robots.txt membocorkan path sensitif',G5,'PASS','Tidak ada Disallow bernuansa sensitif.',0.5,'T1083'); }
  return $o;
}

/* ───────────── PLAN & DISPATCH ───────────── */
function plan():array{
  $p=[['m'=>'headers','l'=>'Header keamanan, WAF & cookie'],['m'=>'methods','l'=>'Metode HTTP & redirect HTTPS'],['m'=>'tls','l'=>'TLS, sertifikat & OCSP'],['m'=>'dns','l'=>'SPF / DMARC / DKIM / CAA / DNSSEC'],['m'=>'wk','l'=>'security.txt, llms.txt, robots.txt']];
  foreach(array_keys(ports_def()) as $pt) $p[]=['m'=>'port','a'=>$pt,'l'=>"Port $pt"];
  for($i=0;$i<ceil(count(subs_def())/8);$i++) $p[]=['m'=>'subs','a'=>$i,'l'=>'Subdomain & takeover #'.($i+1)];
  for($i=0;$i<ceil(count(files_list())/9);$i++) $p[]=['m'=>'files','a'=>$i,'l'=>'File sensitif #'.($i+1)];
  foreach([['probe_a','Directory listing & source map'],['probe_b','Open redirect, SQL error & XSS canary'],['probe_c','CORS reflection'],['admin','Portal admin'],['telemetry','Telemetry & debug'],['api','API, GraphQL & AI endpoint'],['probe_e','SRI, mixed content & bucket']] as $x) $p[]=['m'=>$x[0],'l'=>$x[1]];
  return $p;
}

$in=json_decode((string)file_get_contents('php://input'),true)?:[];
$act=$in['action']??'';
$secret=$CFG['secret']??'';
if(!is_string($secret)||!preg_match('/\A[a-f0-9]{64}\z/i',$secret)){
  out(['ok'=>false,'error'=>'Konfigurasi belum siap. Salin config.example.php menjadi config.local.php, lalu isi secret acak 64 karakter heksadesimal.'],500);
}
if(!is_dir(DATA_DIR)||!is_writable(DATA_DIR)){
  out(['ok'=>false,'error'=>'Folder data/ tidak ada atau tidak dapat ditulis PHP. Buat folder data/ dan atur izin yang sesuai (umumnya 755).'],500);
}
if(!function_exists('curl_init')||!function_exists('curl_multi_init')){
  out(['ok'=>false,'error'=>'Ekstensi PHP cURL tidak aktif. Aktifkan cURL pada pengaturan PHP hosting lalu muat ulang halaman.'],503);
}
$needKey=fn()=>($CFG['access_key']??'')!==''&&!hash_equals((string)$CFG['access_key'],(string)($in['key']??''));

if($act==='start'){
  if($needKey()) out(['ok'=>false,'error'=>'Access key salah.']);
  if(!rl('s|'.cip(),30,3600)) out(['ok'=>false,'error'=>'Terlalu banyak permintaan.'],429);
  $d=norm_domain((string)($in['domain']??'')); if(!$d) out(['ok'=>false,'error'=>'Domain tidak valid.']);
  out(['ok'=>true,'domain'=>$d,'token'=>tok($d),'verify'=>(bool)$CFG['require_verify']]);
}
if($act==='verify'){
  if($needKey()) out(['ok'=>false,'error'=>'Access key salah.']);
  $d=norm_domain((string)($in['domain']??'')); if(!$d) out(['ok'=>false,'error'=>'Domain tidak valid.']);
  if(!rl('v|'.cip(),15,3600)) out(['ok'=>false,'error'=>'Terlalu banyak percobaan verifikasi.'],429);
  try{
    if(!pub_ip($d)) out(['ok'=>false,'error'=>'Domain tidak resolve ke IP publik.']);
    if($CFG['require_verify']){ $v=verify_owner($d); if(!$v['ok']) out(['ok'=>false,'error'=>'Verifikasi gagal: '.$v['why']]); }
  }catch(Throwable $e){
    error_log('SecScan verification error: '.$e->getMessage());
    out(['ok'=>false,'error'=>'Server gagal menyelesaikan verifikasi. Periksa cURL, DNS/koneksi keluar, dan PHP error log.'],500);
  }
  out(['ok'=>true,'ticket'=>mk_ticket($d),'domain'=>$d,'plan'=>plan()]);
}
if($act==='run'){
  $d=chk_ticket((string)($in['ticket']??'')); if(!$d) out(['ok'=>false,'error'=>'Tiket tidak valid / kedaluwarsa — ulangi verifikasi.'],401);
  if(!rl('r|'.cip(),600,3600)) out(['ok'=>false,'error'=>'Rate limit tercapai.'],429);
  $m=(string)($in['m']??''); $a=$in['a']??0;
  try{ switch($m){
    case 'headers':$r=m_headers($d);break; case 'methods':$r=m_methods($d);break; case 'tls':$r=m_tls($d);break;
    case 'dns':$r=m_dns($d);break; case 'wk':$r=m_wk($d);break; case 'port':$r=m_port($d,(int)$a);break;
    case 'subs':$r=m_subs($d,(int)$a);break; case 'files':$r=m_files($d,(int)$a);break;
    case 'probe_a':$r=m_probe_a($d);break; case 'probe_b':$r=m_probe_b($d);break; case 'probe_c':$r=m_probe_c($d);break;
    case 'admin':$r=m_admin($d);break; case 'telemetry':$r=m_telemetry($d);break; case 'api':$r=m_api($d);break;
    case 'probe_e':$r=m_probe_e($d);break; default: out(['ok'=>false,'error'=>'Modul tidak dikenal']);
  } }catch(Throwable $e){ $r=[R('ERR-'.$m,'Modul '.$m,G4,'INFO','Galat internal: '.$e->getMessage(),0)]; }
  out(['ok'=>true,'items'=>$r]);
}
out(['ok'=>false,'error'=>'Aksi tidak dikenal'],400);
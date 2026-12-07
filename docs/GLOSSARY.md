# WADM & Korgan IAM Sözlüğü

Bu sözlük, WADM v0.99.0 ve Korgan IAM v0.26.1 sürümlerinde kullanılan kanonik alan (domain) ve mimari terimleri tanımlar. Terimler alfabetik sırayla listelenmiştir.

---

## A

**Agent (Cluster Agent)**
Bkz. *Cluster Agent*.

---

## C

**Cluster Agent**
WADM mimarisinde, her yönetilen Kubernetes kümesinde (veya sunucuda) çalışan ve Control Plane ile yalnızca dışa doğru (outbound) bağlantı kuran hafif ajan bileşeni. Cluster Agent, gelen bağlantı kabul etmez; Control Plane'e *Reverse WebSocket Tunnel* üzerinden bağlanır. Görevleri: yerel kaynak durumunu toplamak, Control Plane'den gelen komutları (deploy, scale, rollback, config güncelleme) yerel API'ye uygulamak ve sonuçları geri bildirmek. Kimlik doğrulaması *Setup Token* ile ilk kayıt (bootstrap) ve ardından karşılıklı TLS + oturum jetonu ile yapılır. Cluster Agent, *Fail-Closed Configuration* ilkesine uyar: yapılandırma geçersizse veya Control Plane'e bağlantı kurulamazsa yerel iş yüklerini değiştirmez, yalnızca mevcut durumu korur ve hata raporlar.

**Control Plane**
WADM'in merkezi yönetim bileşeni. Tüm Cluster Agent'ların bağlandığı, kaynak envanterinin, politikaların, kullanıcı/rol verisinin ve denetim kayıtlarının tutulduğu sunucu tarafıdır. Control Plane şunları sağlar: çoklu küme görünürlüğü, dağıtım orkestrasyonu, *Korgan IAM* entegrasyonu ile kimlik ve yetkilendirme, *Step-Up Auth* akışları, *KVKK/GDPR Export* uç noktaları ve *Zero-Port-Exposure App Store* kataloğu. Control Plane, Cluster Agent'lara *Reverse WebSocket Tunnel* üzerinden komut gönderir; hiçbir küme Control Plane'e doğrudan gelen bağlantı açmaz.

---

## F

**Fail-Closed Configuration**
WADM'in yapılandırma güvenlik ilkesi. Bir bileşen (Control Plane, Hub, Cluster Agent) başlatılırken yapılandırması doğrulanamazsa, eksikse veya güvenlik açısından tutarsızsa (örneğin zorunlu TLS ayarı yoksa, imza anahtarı geçersizse, *Setup Token* süresi dolmuşsa), bileşen "açık" (fail-open) davranış sergilemez; bunun yerine güvenli biçimde reddeder: başlamaz, isteği reddeder veya yalnızca kısıtlı modda çalışır. Bu ilke, yanlış yapılandırmanın sessizce güvenlik açığına dönüşmesini engeller. Fail-Closed Configuration, WADM'in tüm katmanlarında (Control Plane, Hub, Cluster Agent) uygulanır ve denetim kayıtlarına yazılır.

---

## H

**Hop-by-Hop Header Stripping**
WADM'in ters proxy/tünel katmanında uyguladığı güvenlik kuralı. *Reverse WebSocket Tunnel* ve *Hub* üzerinden geçen HTTP isteklerinde, yalnızca tek bir bağlantı segmenti için anlamlı olan hop-by-hop başlıkları (örneğin `Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`) uçtan uca iletilmez; her atlama noktasında (hop) ayıklanır ve yeniden üretilir. Bu, başlık kaçakçılığı (header smuggling), istek kaçırma (request smuggling) ve tünel içinde yetkisiz başlık enjeksiyonu saldırılarını önler. WADM'de bu ayıklama hem Control Plane girişinde hem de Cluster Agent tarafındaki çıkışta zorunludur; atlanması *Fail-Closed Configuration* ihlali sayılır.

**Hub**
WADM mimarisinde Control Plane ile Cluster Agent'lar arasındaki bağlantı yönlendiricisi. Hub, *Reverse WebSocket Tunnel* oturumlarını sonlandırır ve komutları ilgili Cluster Agent'a yönlendirir. Hub, kimlik doğrulaması yapılmış oturumları yönetir, tünel üzerinden gelen isteklerde *Hop-by-Hop Header Stripping* uygular ve *Korgan Bridge* ile entegre çalışarak kimlik doğrulama/ yetkilendirme kararlarını iletir. Hub, yatay ölçeklenebilir; birden çok Hub örneği aynı Control Plane'e bağlanabilir. Hub, Cluster Agent'lara asla doğrudan gelen bağlantı açmaz.

---

## K

**Korgan Bridge**
WADM ile *Korgan IAM* arasındaki köprü bileşeni. Korgan Bridge, WADM'in kimlik ve yetkilendirme işlemlerini Korgan IAM'in API'lerine (OIDC, oturum doğrulama, *Step-Up Auth*, *Passkey/WebAuthn*, *TOTP*, rol/politika sorguları) çevirir. Bridge, *UDS JSON-RPC 2.0* üzerinden yerel olarak da çalışabilir (yan süreç olarak) veya Control Plane içinde gömülü modda çalışabilir. Korgan Bridge, *Fail-Closed Configuration* ilkesine uyar: Korgan IAM'e ulaşılamazsa kimlik gerektiren istekler reddedilir; açık (fail-open) mod yoktur. Bridge, *KVKK/GDPR Export* isteklerinde kullanıcı verisinin Korgan IAM tarafındaki toplanmasını koordine eder.

**Korgan IAM**
WADM v0.99.0 ile entegre çalışan kimlik ve erişim yönetimi (IAM) sistemi, sürüm v0.26.1. Korgan IAM şunları sağlar: kullanıcı/rol/politika yönetimi, OIDC tabanlı oturumlar, *Passkey/WebAuthn* ve *TOTP* ile çok faktörlü kimlik doğrulama, *Step-Up Auth* (hassas işlemler için ek doğrulama), *Setup Token* üretimi ve doğrulaması, *KVKK/GDPR Export* için veri toplama ve denetim kayıtları. WADM, Korgan IAM'e *Korgan Bridge* üzerinden bağlanır.

**KVKK/GDPR Export**
WADM'in veri sahibi haklarına (KVKK m.11 ve GDPR m.15/20) uyum için sağladığı veri dışa aktarma işlevi. Bir kullanıcı, kendisiyle ilişkili kişisel verilerin (kimlik bilgileri, oturum kayıtları, denetim izleri, erişim geçmişi, varsa profil verileri) makine okunabilir bir formatta (JSON) dışa aktarılmasını talep edebilir. Dışa aktarma, *Korgan IAM* tarafından toplanan verileri ve WADM denetim kayıtlarını kapsar; *Korgan Bridge* bu süreci koordine eder. Dışa aktarma isteği *Step-Up Auth* gerektirir ve tüm dışa aktarma işlemleri denetim kaydına yazılır. Veriler, ilgili mevzuattaki saklama süreleri ve üçüncü kişi verilerinin maskelenmesi kuralları gözetilerek hazırlanır.

---

## O

**Out-of-Process Plugin**
WADM'in eklenti (plugin) mimarisi. Eklentiler, ana süreç (Control Plane, Hub veya Cluster Agent) içinde gömülü olarak değil, ayrı bir işletim sistemi süreci olarak çalışır ve ana süreçle yalnızca tanımlı bir IPC/RPC arayüzü üzerinden konuşur. Bu izolasyon, hatalı veya kötü niyetli bir eklentinin ana sürecin bellek alanına, dosya tanıtıcılarına veya ayrıcalıklarına erişmesini engeller. Out-of-Process Plugin'ler, *UDS JSON-RPC 2.0* üzerinden haberleşir; her eklenti kendi kullanıcı/izin bağlamında çalıştırılır. Eklenti çökmesi ana süreci çökertmez; *Fail-Closed Configuration* gereği eklenti yoksa veya yanıt vermiyorsa ilgili işlev devre dışı kalır.

---

## P

**Passkey/WebAuthn**
WADM ve Korgan IAM'de kullanılan, FIDO2 standardına dayalı parolasız/fiziksel anahtar tabanlı kimlik doğrulama yöntemi. Passkey, cihazda saklanan ve biyometri/PIN ile korunan bir açık anahtar kimlik bilgisidir; sunucuda yalnızca açık anahtar saklanır. WebAuthn, tarayıcı/istemci ile sunucu arasındaki kayıt (registration) ve doğrulama (assertion) protokolüdür. WADM'de Passkey/WebAuthn, oturum açma ve *Step-Up Auth* için birincil güçlü kimlik doğrulama yöntemi olarak kullanılır; *TOTP*'ye göre daha yüksek güven seviyesi sunar ve oltalanma (phishing) direnci sağlar. Kimlik bilgisi kaydı ve doğrulaması Korgan IAM tarafından yönetilir.

---

## R

**Reverse WebSocket Tunnel**
WADM'in Cluster Agent ile Control Plane/Hub arasındaki bağlantı modeli. Geleneksel modelde Control Plane'in her kümeye gelen bağlantı açması gerekirken (ve her kümede gelen port açılması gerekirken), Reverse WebSocket Tunnel modelinde bağlantıyı **Cluster Agent başlatır** ve Control Plane'e (Hub üzerinden) bir WebSocket tüneli açar. Control Plane, komutları bu açık tünel üzerinden Cluster Agent'a gönderir; yanıtlar aynı tünelden geri döner. Bu model, her kümede gelen port açma zorunluluğunu ortadan kaldırır (bkz. *Zero-Port-Exposure App Store* ile birlikte sıfır gelen port hedefi), NAT/firewall arkasındaki kümeleri destekler ve saldırı yüzeyini azaltır. Tünel üzerinden geçen trafikte *Hop-by-Hop Header Stripping* uygulanır; oturum kimlik doğrulaması *Setup Token* sonrası karşılıklı TLS ve oturum jetonu ile yapılır.

---

## S

**Setup Token**
Bir Cluster Agent'ın Control Plane'e ilk kez kaydolması (bootstrap) için kullanılan, tek kullanımlık, süreli ve kriptografik olarak rastgele üretilmiş kayıt jetonu. Setup Token, Korgan IAM tarafından üretilir ve yönetici tarafından Cluster Agent yapılandırmasına yerleştirilir. İlk bağlantıda Cluster Agent bu jetonu sunar; Control Plane jetonu doğrular, tüketir ve Cluster Agent'a kalıcı kimlik bilgilerini (istemci sertifikası, oturum anahtarı) verir. Setup Token tek kullanımlıktır, kısa ömürlüdür (varsayılan 24 saat) ve yeniden kullanım girişimleri denetim kaydına yazılır. Süresi dolmuş veya tüketilmiş jetonla bağlantı *Fail-Closed Configuration* gereği reddedilir.

**Step-Up Auth**
Hassas veya yüksek riskli işlemler öncesinde, mevcut oturumun güven seviyesinin üzerine çıkmak için talep edilen ek kimlik doğrulama. WADM'de örneğin küme silme, üretim ortamına dağıtım, gizli anahtar (secret) görüntüleme, *KVKK/GDPR Export* başlatma veya yeni bir Cluster Agent kaydı gibi işlemler Step-Up Auth gerektirir. Step-Up Auth, *Passkey/WebAuthn* veya *TOTP* ile tamamlanır; tamamlanan yükseltme yalnızca kısa bir süre (varsayılan 5 dakika) ve belirli işlem için geçerlidir. Step-Up Auth başarısız olursa işlem *Fail-Closed Configuration* gereği reddedilir ve denetim kaydına yazılır.

---

## T

**TOTP**
Time-based One-Time Password (zamana dayalı tek kullanımlık parola). RFC 6238 standardına göre, paylaşılan bir gizli anahtar ve geçerli zaman penceresi kullanılarak üretilen 6 haneli doğrulama kodu. WADM ve Korgan IAM'de TOTP, ikinci faktör ve *Step-Up Auth* için kullanılır. TOTP kodu kısa ömürlüdür (varsayılan 30 saniyelik pencere, ±1 pencere tolerans) ve tek kullanımlıktır; aynı kod yeniden kullanılamaz. TOTP, *Passkey/WebAuthn*'e göre daha düşük güven seviyesindedir ve oltalanmaya karşı dirençli değildir; bu nedenle yüksek riskli işlemlerde öncelikli olarak Passkey/WebAuthn tercih edilir.

---

## U

**UDS JSON-RPC 2.0**
WADM bileşenleri arasında yerel (aynı makine üzerinde) iletişim için kullanılan protokol. UDS (Unix Domain Socket), ağ katmanını atlayan ve yalnızca yerel süreçlerin erişebildiği bir soket türüdür; TCP portu açmaz, bu nedenle ağ üzerinden erişilemez. JSON-RPC 2.0, istek/yanıt ve bildirim (notification) mesajlaşmasını tanımlayan hafif bir uzak yordam çağrısı protokolüdür. WADM'de *Out-of-Process Plugin*'ler, *Korgan Bridge*'in yerel modu ve bazı iç yardımcı süreçler UDS JSON-RPC 2.0 üzerinden haberleşir. Soket dosyası izinleri (örneğin 0600) ve süreç sahipliği ile erişim denetimi yapılır; yetkisiz erişim girişimleri *Fail-Closed Configuration* gereği reddedilir ve denetim kaydına yazılır.

---

## W

**WADM (Web Application Deployment Manager)**
Bu sözlüğün kapsadığı ana sistem, sürüm v0.99.0. WADM, çoklu Kubernetes kümelerinde ve sunucularda uygulama dağıtımını, yapılandırmayı ve yaşam döngüsünü yöneten bir platformdur. Bileşenleri: *Control Plane*, *Hub*, *Cluster Agent*, *Korgan Bridge* ve *Zero-Port-Exposure App Store*. Temel mimari ilkeleri: gelen port açmama (*Reverse WebSocket Tunnel*), *Fail-Closed Configuration*, *Hop-by-Hop Header Stripping*, süreç izolasyonu (*Out-of-Process Plugin*, *UDS JSON-RPC 2.0*) ve *Korgan IAM* entegrasyonu ile güçlü kimlik doğrulama (*Passkey/WebAuthn*, *TOTP*, *Step-Up Auth*).

**WAL Mode**
SQLite veritabanlarında kullanılan Write-Ahead Logging (önceden yazma günlüğü) modu. WADM'de Control Plane ve Hub'ın yerel durum veritabanları WAL modunda çalışır. WAL modunda yazma işlemleri önce ayrı bir günlük dosyasına (WAL) yazılır, ardından ana veritabanına uygulanır; bu, okuyucuların yazma sırasında engellenmemesini sağlar (eşzamanlı okuma/yazma) ve çökme durumunda günlükten kurtarma (recovery) ile tutarlılık sağlar. WAL modu, `PRAGMA journal_mode=WAL` ile etkinleştirilir ve `synchronous=NORMAL` ile birlikte kullanıldığında performans ile dayanıklılık arasında denge kurar. WADM'de WAL modu zorunludur; devre dışı bırakılması *Fail-Closed Configuration* ihlali sayılır.

---

## Z

**Zero-Port-Exposure App Store**
WADM'in uygulama kataloğu ve dağıtım modeli. "Sıfır port açma" ilkesi, yönetilen kümelerde hiçbir gelen (inbound) portun yönetim amacıyla açılmamasını hedefler: Control Plane ile iletişim yalnızca Cluster Agent'ın başlattığı *Reverse WebSocket Tunnel* üzerinden yürür; uygulama trafiği ise yalnızca uygulamanın kendi tanımlı portlarından ve tanımlı giriş noktalarından (ingress) sunulur. App Store, dağıtılabilir uygulama şablonlarını (manifest, Helm chart, politika ve gizli anahtar referansları) içerir; şablonlar imzalıdır ve dağıtım öncesi doğrulanır. App Store'dan dağıtım, *Step-Up Auth* ve politika denetimlerinden geçer; imza doğrulaması başarısız olursa dağıtım *Fail-Closed Configuration* gereği reddedilir.# WADM & Korgan IAM Sözlüğü

Bu sözlük, WADM v0.99.0 ve Korgan IAM v0.26.1 sürümlerinde kullanılan kanonik alan (domain) ve mimari terimleri tanımlar. Terimler alfabetik sırayla listelenmiştir.

---

## A

**Agent (Cluster Agent)**
Bkz. *Cluster Agent*.

---

## C

**Cluster Agent**
WADM mimarisinde, her yönetilen Kubernetes kümesinde (veya sunucuda) çalışan ve Control Plane ile yalnızca dışa doğru (outbound) bağlantı kuran hafif ajan bileşeni. Cluster Agent, gelen bağlantı kabul etmez; Control Plane'e *Reverse WebSocket Tunnel* üzerinden bağlanır. Görevleri: yerel kaynak durumunu toplamak, Control Plane'den gelen komutları (deploy, scale, rollback, config güncelleme) yerel API'ye uygulamak ve sonuçları geri bildirmek. Kimlik doğrulaması *Setup Token* ile ilk kayıt (bootstrap) ve ardından karşılıklı TLS + oturum jetonu ile yapılır. Cluster Agent, *Fail-Closed Configuration* ilkesine uyar: yapılandırma geçersizse veya Control Plane'e bağlantı kurulamazsa yerel iş yüklerini değiştirmez, yalnızca mevcut durumu korur ve hata raporlar.

**Control Plane**
WADM'in merkezi yönetim bileşeni. Tüm Cluster Agent'ların bağlandığı, kaynak envanterinin, politikaların, kullanıcı/rol verisinin ve denetim kayıtlarının tutulduğu sunucu tarafıdır. Control Plane şunları sağlar: çoklu küme görünürlüğü, dağıtım orkestrasyonu, *Korgan IAM* entegrasyonu ile kimlik ve yetkilendirme, *Step-Up Auth* akışları, *KVKK/GDPR Export* uç noktaları ve *Zero-Port-Exposure App Store* kataloğu. Control Plane, Cluster Agent'lara *Reverse WebSocket Tunnel* üzerinden komut gönderir; hiçbir küme Control Plane'e doğrudan gelen bağlantı açmaz.

---

## F

**Fail-Closed Configuration**
WADM'in yapılandırma güvenlik ilkesi. Bir bileşen (Control Plane, Hub, Cluster Agent) başlatılırken yapılandırması doğrulanamazsa, eksikse veya güvenlik açısından tutarsızsa (örneğin zorunlu TLS ayarı yoksa, imza anahtarı geçersizse, *Setup Token* süresi dolmuşsa), bileşen "açık" (fail-open) davranış sergilemez; bunun yerine güvenli biçimde reddeder: başlamaz, isteği reddeder veya yalnızca kısıtlı modda çalışır. Bu ilke, yanlış yapılandırmanın sessizce güvenlik açığına dönüşmesini engeller. Fail-Closed Configuration, WADM'in tüm katmanlarında (Control Plane, Hub, Cluster Agent) uygulanır ve denetim kayıtlarına yazılır.

---

## H

**Hop-by-Hop Header Stripping**
WADM'in ters proxy/tünel katmanında uyguladığı güvenlik kuralı. *Reverse WebSocket Tunnel* ve *Hub* üzerinden geçen HTTP isteklerinde, yalnızca tek bir bağlantı segmenti için anlamlı olan hop-by-hop başlıkları (örneğin `Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`) uçtan uca iletilmez; her atlama noktasında (hop) ayıklanır ve yeniden üretilir. Bu, başlık kaçakçılığı (header smuggling), istek kaçırma (request smuggling) ve tünel içinde yetkisiz başlık enjeksiyonu saldırılarını önler. WADM'de bu ayıklama hem Control Plane girişinde hem de Cluster Agent tarafındaki çıkışta zorunludur; atlanması *Fail-Closed Configuration* ihlali sayılır.

**Hub**
WADM mimarisinde Control Plane ile Cluster Agent'lar arasındaki bağlantı yönlendiricisi. Hub, *Reverse WebSocket Tunnel* oturumlarını sonlandırır ve komutları ilgili Cluster Agent'a yönlendirir. Hub, kimlik doğrulaması yapılmış oturumları yönetir, tünel üzerinden gelen isteklerde *Hop-by-Hop Header Stripping* uygular ve *Korgan Bridge* ile entegre çalışarak kimlik doğrulama/ yetkilendirme kararlarını iletir. Hub, yatay ölçeklenebilir; birden çok Hub örneği aynı Control Plane'e bağlanabilir. Hub, Cluster Agent'lara asla doğrudan gelen bağlantı açmaz.

---

## K

**Korgan Bridge**
WADM ile *Korgan IAM* arasındaki köprü bileşeni. Korgan Bridge, WADM'in kimlik ve yetkilendirme işlemlerini Korgan IAM'in API'lerine (OIDC, oturum doğrulama, *Step-Up Auth*, *Passkey/WebAuthn*, *TOTP*, rol/politika sorguları) çevirir. Bridge, *UDS JSON-RPC 2.0* üzerinden yerel olarak da çalışabilir (yan süreç olarak) veya Control Plane içinde gömülü modda çalışabilir. Korgan Bridge, *Fail-Closed Configuration* ilkesine uyar: Korgan IAM'e ulaşılamazsa kimlik gerektiren istekler reddedilir; açık (fail-open) mod yoktur. Bridge, *KVKK/GDPR Export* isteklerinde kullanıcı verisinin Korgan IAM tarafındaki toplanmasını koordine eder.

**Korgan IAM**
WADM v0.99.0 ile entegre çalışan kimlik ve erişim yönetimi (IAM) sistemi, sürüm v0.26.1. Korgan IAM şunları sağlar: kullanıcı/rol/politika yönetimi, OIDC tabanlı oturumlar, *Passkey/WebAuthn* ve *TOTP* ile çok faktörlü kimlik doğrulama, *Step-Up Auth* (hassas işlemler için ek doğrulama), *Setup Token* üretimi ve doğrulaması, *KVKK/GDPR Export* için veri toplama ve denetim kayıtları. WADM, Korgan IAM'e *Korgan Bridge* üzerinden bağlanır.

**KVKK/GDPR Export**
WADM'in veri sahibi haklarına (KVKK m.11 ve GDPR m.15/20) uyum için sağladığı veri dışa aktarma işlevi. Bir kullanıcı, kendisiyle ilişkili kişisel verilerin (kimlik bilgileri, oturum kayıtları, denetim izleri, erişim geçmişi, varsa profil verileri) makine okunabilir bir formatta (JSON) dışa aktarılmasını talep edebilir. Dışa aktarma, *Korgan IAM* tarafından toplanan verileri ve WADM denetim kayıtlarını kapsar; *Korgan Bridge* bu süreci koordine eder. Dışa aktarma isteği *Step-Up Auth* gerektirir ve tüm dışa aktarma işlemleri denetim kaydına yazılır. Veriler, ilgili mevzuattaki saklama süreleri ve üçüncü kişi verilerinin maskelenmesi kuralları gözetilerek hazırlanır.

---

## O

**Out-of-Process Plugin**
WADM'in eklenti (plugin) mimarisi. Eklentiler, ana süreç (Control Plane, Hub veya Cluster Agent) içinde gömülü olarak değil, ayrı bir işletim sistemi süreci olarak çalışır ve ana süreçle yalnızca tanımlı bir IPC/RPC arayüzü üzerinden konuşur. Bu izolasyon, hatalı veya kötü niyetli bir eklentinin ana sürecin bellek alanına, dosya tanıtıcılarına veya ayrıcalıklarına erişmesini engeller. Out-of-Process Plugin'ler, *UDS JSON-RPC 2.0* üzerinden haberleşir; her eklenti kendi kullanıcı/izin bağlamında çalıştırılır. Eklenti çökmesi ana süreci çökertmez; *Fail-Closed Configuration* gereği eklenti yoksa veya yanıt vermiyorsa ilgili işlev devre dışı kalır.

---

## P

**Passkey/WebAuthn**
WADM ve Korgan IAM'de kullanılan, FIDO2 standardına dayalı parolasız/fiziksel anahtar tabanlı kimlik doğrulama yöntemi. Passkey, cihazda saklanan ve biyometri/PIN ile korunan bir açık anahtar kimlik bilgisidir; sunucuda yalnızca açık anahtar saklanır. WebAuthn, tarayıcı/istemci ile sunucu arasındaki kayıt (registration) ve doğrulama (assertion) protokolüdür. WADM'de Passkey/WebAuthn, oturum açma ve *Step-Up Auth* için birincil güçlü kimlik doğrulama yöntemi olarak kullanılır; *TOTP*'ye göre daha yüksek güven seviyesi sunar ve oltalanma (phishing) direnci sağlar. Kimlik bilgisi kaydı ve doğrulaması Korgan IAM tarafından yönetilir.

---

## R

**Reverse WebSocket Tunnel**
WADM'in Cluster Agent ile Control Plane/Hub arasındaki bağlantı modeli. Geleneksel modelde Control Plane'in her kümeye gelen bağlantı açması gerekirken (ve her kümede gelen port açılması gerekirken), Reverse WebSocket Tunnel modelinde bağlantıyı **Cluster Agent başlatır** ve Control Plane'e (Hub üzerinden) bir WebSocket tüneli açar. Control Plane, komutları bu açık tünel üzerinden Cluster Agent'a gönderir; yanıtlar aynı tünelden geri döner. Bu model, her kümede gelen port açma zorunluluğunu ortadan kaldırır (bkz. *Zero-Port-Exposure App Store* ile birlikte sıfır gelen port hedefi), NAT/firewall arkasındaki kümeleri destekler ve saldırı yüzeyini azaltır. Tünel üzerinden geçen trafikte *Hop-by-Hop Header Stripping* uygulanır; oturum kimlik doğrulaması *Setup Token* sonrası karşılıklı TLS ve oturum jetonu ile yapılır.

---

## S

**Setup Token**
Bir Cluster Agent'ın Control Plane'e ilk kez kaydolması (bootstrap) için kullanılan, tek kullanımlık, süreli ve kriptografik olarak rastgele üretilmiş kayıt jetonu. Setup Token, Korgan IAM tarafından üretilir ve yönetici tarafından Cluster Agent yapılandırmasına yerleştirilir. İlk bağlantıda Cluster Agent bu jetonu sunar; Control Plane jetonu doğrular, tüketir ve Cluster Agent'a kalıcı kimlik bilgilerini (istemci sertifikası, oturum anahtarı) verir. Setup Token tek kullanımlıktır, kısa ömürlüdür (varsayılan 24 saat) ve yeniden kullanım girişimleri denetim kaydına yazılır. Süresi dolmuş veya tüketilmiş jetonla bağlantı *Fail-Closed Configuration* gereği reddedilir.

**Step-Up Auth**
Hassas veya yüksek riskli işlemler öncesinde, mevcut oturumun güven seviyesinin üzerine çıkmak için talep edilen ek kimlik doğrulama. WADM'de örneğin küme silme, üretim ortamına dağıtım, gizli anahtar (secret) görüntüleme, *KVKK/GDPR Export* başlatma veya yeni bir Cluster Agent kaydı gibi işlemler Step-Up Auth gerektirir. Step-Up Auth, *Passkey/WebAuthn* veya *TOTP* ile tamamlanır; tamamlanan yükseltme yalnızca kısa bir süre (varsayılan 5 dakika) ve belirli işlem için geçerlidir. Step-Up Auth başarısız olursa işlem *Fail-Closed Configuration* gereği reddedilir ve denetim kaydına yazılır.

---

## T

**TOTP**
Time-based One-Time Password (zamana dayalı tek kullanımlık parola). RFC 6238 standardına göre, paylaşılan bir gizli anahtar ve geçerli zaman penceresi kullanılarak üretilen 6 haneli doğrulama kodu. WADM ve Korgan IAM'de TOTP, ikinci faktör ve *Step-Up Auth* için kullanılır. TOTP kodu kısa ömürlüdür (varsayılan 30 saniyelik pencere, ±1 pencere tolerans) ve tek kullanımlıktır; aynı kod yeniden kullanılamaz. TOTP, *Passkey/WebAuthn*'e göre daha düşük güven seviyesindedir ve oltalanmaya karşı dirençli değildir; bu nedenle yüksek riskli işlemlerde öncelikli olarak Passkey/WebAuthn tercih edilir.

---

## U

**UDS JSON-RPC 2.0**
WADM bileşenleri arasında yerel (aynı makine üzerinde) iletişim için kullanılan protokol. UDS (Unix Domain Socket), ağ katmanını atlayan ve yalnızca yerel süreçlerin erişebildiği bir soket türüdür; TCP portu açmaz, bu nedenle ağ üzerinden erişilemez. JSON-RPC 2.0, istek/yanıt ve bildirim (notification) mesajlaşmasını tanımlayan hafif bir uzak yordam çağrısı protokolüdür. WADM'de *Out-of-Process Plugin*'ler, *Korgan Bridge*'in yerel modu ve bazı iç yardımcı süreçler UDS JSON-RPC 2.0 üzerinden haberleşir. Soket dosyası izinleri (örneğin 0600) ve süreç sahipliği ile erişim denetimi yapılır; yetkisiz erişim girişimleri *Fail-Closed Configuration* gereği reddedilir ve denetim kaydına yazılır.

---

## W

**WADM (Web Application Deployment Manager)**
Bu sözlüğün kapsadığı ana sistem, sürüm v0.99.0. WADM, çoklu Kubernetes kümelerinde ve sunucularda uygulama dağıtımını, yapılandırmayı ve yaşam döngüsünü yöneten bir platformdur. Bileşenleri: *Control Plane*, *Hub*, *Cluster Agent*, *Korgan Bridge* ve *Zero-Port-Exposure App Store*. Temel mimari ilkeleri: gelen port açmama (*Reverse WebSocket Tunnel*), *Fail-Closed Configuration*, *Hop-by-Hop Header Stripping*, süreç izolasyonu (*Out-of-Process Plugin*, *UDS JSON-RPC 2.0*) ve *Korgan IAM* entegrasyonu ile güçlü kimlik doğrulama (*Passkey/WebAuthn*, *TOTP*, *Step-Up Auth*).

**WAL Mode**
SQLite veritabanlarında kullanılan Write-Ahead Logging (önceden yazma günlüğü) modu. WADM'de Control Plane ve Hub'ın yerel durum veritabanları WAL modunda çalışır. WAL modunda yazma işlemleri önce ayrı bir günlük dosyasına (WAL) yazılır, ardından ana veritabanına uygulanır; bu, okuyucuların yazma sırasında engellenmemesini sağlar (eşzamanlı okuma/yazma) ve çökme durumunda günlükten kurtarma (recovery) ile tutarlılık sağlar. WAL modu, `PRAGMA journal_mode=WAL` ile etkinleştirilir ve `synchronous=NORMAL` ile birlikte kullanıldığında performans ile dayanıklılık arasında denge kurar. WADM'de WAL modu zorunludur; devre dışı bırakılması *Fail-Closed Configuration* ihlali sayılır.

---

## Z

**Zero-Port-Exposure App Store**
WADM'in uygulama kataloğu ve dağıtım modeli. "Sıfır port açma" ilkesi, yönetilen kümelerde hiçbir gelen (inbound) portun yönetim amacıyla açılmamasını hedefler: Control Plane ile iletişim yalnızca Cluster Agent'ın başlattığı *Reverse WebSocket Tunnel* üzerinden yürür; uygulama trafiği ise yalnızca uygulamanın kendi tanımlı portlarından ve tanımlı giriş noktalarından (ingress) sunulur. App Store, dağıtılabilir uygulama şablonlarını (manifest, Helm chart, politika ve gizli anahtar referansları) içerir; şablonlar imzalıdır ve dağıtım öncesi doğrulanır. App Store'dan dağıtım, *Step-Up Auth* ve politika denetimlerinden geçer; imza doğrulaması başarısız olursa dağıtım *Fail-Closed Configuration* gereği reddedilir.

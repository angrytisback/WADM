# ADR 0004: Modüler API Katmanı Sınırları ve Asenkron Yük Devretme

## Durum

Kabul Edildi

## Bağlam

WADM kod tabanında API katmanı büyüdükçe, sorumlulukların karıştığı ve modüller arası bağımlılıkların yanlış yönde aktığı yapısal sorunlar ortaya çıktı:

1. **Karışık iş alanı ve kalıcılık mantığı:** `src/api/jobs.rs` dosyası, iş (job) alanı mantığını doğrudan veritabanı kalıcılığı ve HTTP denetleyicileriyle birleştiriyordu. Bu karışıklık, `ssl/renewal.rs`, `plugins/installer.rs` ve `cluster/agent.rs` gibi alt seviye modüllerin `crate::api::jobs` üzerine yukarı yönlü bağımlılık geliştirmesine neden oldu. Bu, katmanlı mimarinin temel ilkesi olan "bağımlılıklar içe doğru akmalıdır" kuralını ihlal ediyordu.

2. **Şişmiş modül:** `src/api/system.rs` dosyası 2.128 satıra ulaşmıştı. Tek bir dosyada bu kadar çok sorumluluğun bir arada bulunması, bakımı zorlaştırıyor, kod incelemelerini geciktiriyor ve değişikliklerin yan etkilerini öngörmeyi zorlaştırıyordu.

3. **Asenkron işleyicilerde engelleyici çağrılar:** Asenkron HTTP işleyicileri, doğrudan `std::fs` ve `std::process::Command` gibi engelleyici (blocking) API'leri çağırıyordu. Bu çağrılar Tokio çalışan iş parçacıklarını (worker thread) bloke ederek, yüksek eşzamanlılık altında gecikmelere ve işlemci açlığına yol açıyordu.

## Karar

Yukarıdaki sorunları çözmek için üç ana yapısal karar alınmıştır:

1. **İş kalıcılığının ayrıştırılması:** İş kalıcılığı, tür tanımları ve günlük olayları `src/jobs/` altına taşınacaktır. `jobs` ile `plugins` arasındaki döngüsel bağımlılık, paylaşılan bir `JobProgressSink` soyutlaması ve temiz bir alan sınırı aracılığıyla kırılacaktır. Böylece `src/api/jobs.rs` yalnızca HTTP'ye özgü sorumlulukları üstlenecektir.

2. **`src/api/system.rs` dosyasının bölünmesi:** Şişmiş `src/api/system.rs` dosyası, `src/api/system/` altında odaklanmış alt modüllere ayrılacak ve `mod.rs` üzerinden temiz bir şekilde yeniden dışa aktarılacaktır. Bu, modülün iç yapısını düzenlerken dışarıya karşı mevcut genel API yüzeyini koruyacaktır.

3. **Engelleyici işlemlerin asenkron yük devretmesi:** Asenkron sıcak yollarda (hot path) doğrudan çağrılan `std::fs` ve `std::process::Command` gibi engelleyici işlemler, `tokio::task::spawn_blocking` kullanılarak ayrı bir engelleme havuzuna (blocking pool) devredilecektir. Bu, Tokio çalışan iş parçacıklarının serbest kalmasını ve sistemin eşzamanlı yük altında duyarlı kalmasını sağlayacaktır.

## Sonuçlar

- **Temiz içe dönük bağımlılık grafiği:** Alt seviye modüller artık `crate::api::jobs` üzerine yukarı yönlü bağımlılık geliştirmeyecek; bağımlılıklar içe doğru akacaktır. `src/jobs/` modülü, hem API katmanı hem de alt seviye modüller tarafından kullanılabilecek ortak bir alan katmanı sağlayacaktır.

- **Sıfır genel API kırılması:** `src/api/system/` altındaki bölünmüş modüller `mod.rs` aracılığıyla temiz bir şekilde yeniden dışa aktarılacak, böylece mevcut çağrı noktaları ve genel API yüzeyi değişmeden korunacaktır. Dışarıya karşı davranışsal bir değişiklik olmayacaktır.

- **Engellemesiz Tokio çalışan iş parçacıkları:** `spawn_blocking` kullanımı sayesinde engelleyici dosya sistemi ve süreç çağrıları, Tokio'nun çalışan iş parçacıklarını bloke etmeyecek; bu da eşzamanlı istekler altında daha iyi gecikme ve verim sağlayacaktır.

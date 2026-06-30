use criterion::{criterion_group, criterion_main, Criterion};

fn benchmark(c: &mut Criterion) {
    c.bench_function("noop", |b| b.iter(|| ()));
}

criterion_group!(benches, benchmark);
criterion_main!(benches);

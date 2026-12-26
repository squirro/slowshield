//! The in-memory cache: one for everything, with a ceiling on its total weight. Least recently used entries go first.

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use crate::lock;

struct Entry {
    value: Arc<dyn Any + Send + Sync>,
    weight: usize,
    expires: f64,
    used: u64,
}

#[derive(Default)]
struct State {
    entries: HashMap<Arc<str>, Entry>,
    order: BTreeMap<u64, Arc<str>>, // by last use
    tick: u64,
    weight: usize,
}

impl State {
    fn remove(&mut self, key: &str) {
        if let Some(e) = self.entries.remove(key) {
            self.order.remove(&e.used);
            self.weight -= e.weight;
        }
    }
}

pub struct MemoryCache {
    max: usize,
    state: Mutex<State>,
}

impl MemoryCache {
    pub fn new(max_bytes: usize) -> Self {
        MemoryCache { max: max_bytes, state: Mutex::default() }
    }

    pub fn get<T: Any + Send + Sync>(&self, key: &str, now: f64) -> Option<Arc<T>> {
        let mut s = lock(&self.state);
        s.tick += 1;
        let tick = s.tick;
        let State { entries, order, .. } = &mut *s;
        let e = entries.get_mut(key)?;
        if e.expires <= now {
            return None; // left in place: a newer value for the key replaces it, or it ages out
        }
        if let Some(k) = order.remove(&e.used) {
            order.insert(tick, k);
        }
        e.used = tick;
        e.value.clone().downcast().ok()
    }

    pub fn put<T: Any + Send + Sync>(&self, key: &str, value: Arc<T>, weight: usize, expires: f64) {
        let weight = weight + key.len() * 2 + 128;
        let mut s = lock(&self.state);
        s.remove(key);
        if weight > self.max {
            return;
        }
        while s.weight + weight > self.max {
            let Some(oldest) = s.order.first_key_value().map(|(_, k)| k.clone()) else {
                break;
            };
            s.remove(&oldest);
        }
        s.tick += 1;
        let used = s.tick;
        let key: Arc<str> = key.into();
        s.order.insert(used, key.clone());
        s.weight += weight;
        s.entries.insert(key, Entry { value, weight, expires, used });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_the_least_recently_used() {
        let c = MemoryCache::new(900);
        for k in ["a", "b", "c"] {
            c.put(k, Arc::new(k.to_owned()), 200, 10.0);
        }
        assert!(c.get::<String>("a", 1.0).is_none()); // three don't fit
        assert!(c.get::<String>("b", 1.0).is_some());
        c.put("d", Arc::new("d".to_owned()), 200, 10.0);
        assert!(c.get::<String>("c", 1.0).is_none() && c.get::<String>("b", 1.0).is_some());
        assert!(c.get::<String>("b", 10.0).is_none()); // expired
        assert!(c.get::<u32>("d", 1.0).is_none()); // another type
        c.put("huge", Arc::new(1u32), 5000, 10.0);
        assert!(c.get::<u32>("huge", 1.0).is_none() && c.get::<String>("d", 1.0).is_some());
    }
}

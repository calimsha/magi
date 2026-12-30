// A read of the API that a view holds. It is loaded once at the start and again on demand, and the last reload asked
// for wins.
import { ref, shallowRef, type Ref } from 'vue'

export interface Resource<T> {
  data: Ref<T | null>
  error: Ref<string | null>
  loading: Ref<boolean>
  reload: () => Promise<void>
}

export function useResource<T>(load: () => Promise<T | null>): Resource<T> {
  const data = shallowRef<T | null>(null)
  const error = ref<string | null>(null)
  const loading = ref(false)
  let seq = 0
  async function reload() {
    const mine = ++seq
    loading.value = true
    try {
      const v = await load()
      if (mine !== seq) return
      if (v !== null) data.value = v // null: unchanged (a 204)
      error.value = null
    } catch (e) {
      if (mine === seq) error.value = e instanceof Error ? e.message : String(e)
    } finally {
      if (mine === seq) loading.value = false
    }
  }
  void reload()
  return { data, error, loading, reload }
}

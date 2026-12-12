import { useEffect, useRef } from 'react'
import { useMutation } from '@tanstack/react-query'
import { useAuthStore } from '@/stores/auth'
import { downloadBlob } from './export'

type ExportRequest = () => Promise<{ blob: Blob; filename: string }>
type ExportJob = { session: number; id: number; request: ExportRequest }

export function useSessionExport(request: ExportRequest, onDownloaded: () => void) {
  const latest = useRef(0)
  useEffect(() => () => { latest.current++ }, [])

  const { mutate, reset, isPending, isError } = useMutation({
    gcTime: 0,
    mutationFn: async (job: ExportJob) => {
      const current = () => {
        const { session, user, isAuthenticated } = useAuthStore.getState()
        return job.id === latest.current && job.session === session && isAuthenticated
          && (user?.role === 'analyst' || user?.role === 'admin')
      }
      // A paused export may resume after sign-out. The session can also change during the POST.
      if (!current()) return
      const { blob, filename } = await job.request()
      if (!current()) return
      downloadBlob(blob, filename)
      onDownloaded()
    },
  })

  return {
    isPending, isError,
    reset() { latest.current++; reset() },
    mutate() { mutate({ session: useAuthStore.getState().session, id: ++latest.current, request }) },
  }
}

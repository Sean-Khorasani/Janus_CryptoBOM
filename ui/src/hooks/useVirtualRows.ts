import { useCallback, useEffect, useRef, useState, type UIEvent } from "react";

type VirtualRowsOptions = {
  total: number;
  rowHeight: number;
  overscan?: number;
  initialViewportHeight?: number;
};

/**
 * Lightweight fixed-row-height windowing for scroll containers. Returns the
 * visible index range plus the bindings needed on the scroll element.
 */
export function useVirtualRows({
  total,
  rowHeight,
  overscan = 4,
  initialViewportHeight = 480,
}: VirtualRowsOptions) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(initialViewportHeight);

  useEffect(() => {
    const element = containerRef.current;
    if (!element) return;
    const update = () => setViewportHeight(element.clientHeight || initialViewportHeight);
    update();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(update);
    observer.observe(element);
    return () => observer.disconnect();
  }, [initialViewportHeight]);

  const onScroll = useCallback((event: UIEvent<HTMLDivElement>) => {
    setScrollTop(event.currentTarget.scrollTop);
  }, []);

  const safeRowHeight = Math.max(1, rowHeight);
  const start = Math.max(0, Math.floor(scrollTop / safeRowHeight) - overscan);
  const end = Math.min(total, Math.max(start, Math.ceil((scrollTop + viewportHeight) / safeRowHeight) + overscan));

  return { containerRef, onScroll, start, end };
}

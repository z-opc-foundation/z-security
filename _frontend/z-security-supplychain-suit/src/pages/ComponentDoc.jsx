import {ComponentDoc} from '@yuku123/z-frontend-common/ui'
import docMarkdown from '../DOC.md?raw'

/**
 * 组件文档页 —— 文档内容来自本包 src/DOC.md（编译期 ?raw 内联，零额外请求）。
 */
export default function ComponentDocPage() {
    return <ComponentDoc markdown={docMarkdown} title="组件文档 — z-security-supplychain" />
}

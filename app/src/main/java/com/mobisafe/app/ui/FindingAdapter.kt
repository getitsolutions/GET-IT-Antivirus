package com.mobisafe.app.ui

import android.annotation.SuppressLint
import android.content.res.ColorStateList
import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.core.view.ViewCompat
import androidx.core.view.isVisible
import androidx.recyclerview.widget.RecyclerView
import com.mobisafe.app.databinding.ItemFindingBinding
import com.mobisafe.app.model.Action
import com.mobisafe.app.model.Finding

class FindingAdapter(private val onAction: (Finding, Action) -> Unit) : RecyclerView.Adapter<FindingAdapter.VH>() {

    private val items = mutableListOf<Finding>()

    class VH(val b: ItemFindingBinding) : RecyclerView.ViewHolder(b.root)

    @SuppressLint("NotifyDataSetChanged")
    fun submit(list: List<Finding>) {
        items.clear()
        items.addAll(list)
        notifyDataSetChanged()
    }

    fun remove(f: Finding) {
        val i = items.indexOfFirst { it.id == f.id }
        if (i >= 0) {
            items.removeAt(i)
            notifyItemRemoved(i)
        }
    }

    fun all(): List<Finding> = items.toList()

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int) =
        VH(ItemFindingBinding.inflate(LayoutInflater.from(parent.context), parent, false))

    override fun getItemCount() = items.size

    override fun onBindViewHolder(h: VH, position: Int) {
        val f = items[position]
        h.b.txtSeverity.text = f.severity.label
        ViewCompat.setBackgroundTintList(h.b.txtSeverity, ColorStateList.valueOf(f.severity.color))
        h.b.txtTitle.text = f.title
        h.b.txtDetail.text = f.detail
        val buttons = listOf(h.b.btn1, h.b.btn2, h.b.btn3)
        buttons.forEachIndexed { i, btn ->
            val a = f.actions.getOrNull(i)
            btn.isVisible = a != null
            if (a != null) {
                btn.text = a.label
                btn.setOnClickListener { onAction(f, a) }
            }
        }
        h.b.btnRow.isVisible = f.actions.isNotEmpty()
    }
}
